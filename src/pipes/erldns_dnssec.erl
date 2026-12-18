-module(erldns_dnssec).
-moduledoc """
DNSSEC implementation.

If you want to enable DNSSEC, you need to add this module to the packet pipeline _after_ a resolver,
that being an authoritative (e.g. `m:erldns_resolver`) or recursive
(e.g. `m:erldns_resolver_recursive`).

You also need to provide the zone keys for signing, during loading,
see [`ZONES`](priv/zones/ZONES.md) for more details.

## Configuration

```erlang
{erldns, [
    {dnssec, #{
        authenticated_data => false %% Set AD on answers from signed zones (default: false)
    }}
]}
```

RFC 4035 §3.1.6 lets an authoritative server set AD only when explicitly configured to, and only for
zones it obtained by secure means: enable it only if zones reach erldns over an authenticated
channel.

## Delegation points

The resolver puts the delegation a response refers to in the pipeline opts as `zonecut`
(see `m:erldns_resolver`), and a referral is completed as RFC 4035 §3.1.4 requires: the authority
section carries the delegation's DS RRset and its RRSIG, or an NSEC at the delegation name proving
there is none. NS RRsets at delegation points, glue, and records occluded by a cut are never signed
(§2.2), and an NSEC at a delegation name advertises only NS, DS, RRSIG and NSEC (RFC 4034 §4.1.2).

## NSEC type-mapper extension

When a name only carries a custom type (e.g. a record that another pipeline stage synthesizes into
A/CNAME at query time), the authenticated-denial NSEC record for that name must still advertise the
_standard_ types the client will actually receive, or validating resolvers reject the answer. A
mapper widens the NSEC type bitmap accordingly.

A mapper is a `fun((RecordType, QType) -> [Type])` implementing the `c:nsec_rr_type_mapper/2`
callback. To register one, the owning pipeline stage calls `add_nsec_type_mapper/3` from its own
`c:erldns_pipeline:prepare/1`:

```erlang
prepare(Opts) ->
    erldns_dnssec:add_nsec_type_mapper(Opts, [?CUSTOM_TYPE], fun ?MODULE:nsec_rr_type_mapper/2).
```
""".

-include_lib("dns_erlang/include/dns.hrl").
-include_lib("kernel/include/logger.hrl").
-include_lib("erldns/include/erldns.hrl").

-behaviour(erldns_pipeline).

-export([prepare/1, call/2, deps/0]).
-export([get_signed_records/1, get_signed_zone_records/1]).
-export([rrsig_for_zone_rrset/2]).
-export([add_nsec_type_mapper/3]).

-ifdef(TEST).
-export([
    handle/8,
    requires_key_signing_key/1,
    choose_signer_for_rrset/2,
    find_unique_lookups/1,
    map_nsec_rr_types/3,
    next_dname/3
]).
-endif.

-doc """
NSEC type-mapper extension callback.

Pipeline stages that introduce custom record types (e.g. ALIAS) implement this to widen the NSEC
type bitmap: given a record type present at a name and the query type, return the standard DNS types
the custom type should be advertised as. The mapper is registered into the pipeline opts with
`add_nsec_type_mapper/3` from the stage's `c:erldns_pipeline:prepare/1`.
""".
-callback nsec_rr_type_mapper(RecordType :: dns:type(), QType :: dns:type()) -> [dns:type()].
-optional_callbacks([nsec_rr_type_mapper/2]).

-type nsec_type_mapper_fun() :: fun((dns:type(), dns:type()) -> [dns:type()]).
-type nsec_type_mappers() :: #{dns:type() => nsec_type_mapper_fun()}.
-export_type([nsec_type_mappers/0, nsec_type_mapper_fun/0]).

%% The zone cuts of a zone, by the labels of the delegation name.
-type cuts() :: #{dns:labels() => true}.
-type position() :: none | at | below.
%% Whether a denial is of the name or of the type at it.
-type denial() :: nxdomain | nodata.

-define(NEXT_DNAME_PART, <<"\000">>).
-define(LOG_METADATA, #{domain => [erldns, pipeline, dnssec]}).

-doc "`c:erldns_pipeline:deps/0` callback.".
-spec deps() -> erldns_pipeline:deps().
deps() ->
    #{prerequisites => [erldns_questions, erldns_resolver]}.

-doc "`c:erldns_pipeline:prepare/1` callback.".
-spec prepare(erldns_pipeline:opts()) -> erldns_pipeline:opts().
prepare(Opts) ->
    Opts#{
        dnssec => false,
        nsec_type_mappers => maps:get(nsec_type_mappers, Opts, #{}),
        dnssec_authenticated_data => authenticated_data()
    }.

-spec authenticated_data() -> boolean().
authenticated_data() ->
    case application:get_env(erldns, dnssec, #{}) of
        #{authenticated_data := Bool} when is_boolean(Bool) -> Bool;
        _ -> false
    end.

-doc """
Register an NSEC type mapper for the given record types into the pipeline opts.

Extension pipes call this from their own `c:erldns_pipeline:prepare/1`. Because every pipe's
`prepare/1` contributes to the single, shared pipeline opts that is later merged into every query,
the mappers are available to this module's `call/2` at run-time as a plain map lookup — no global
registry, no process hop.
""".
-spec add_nsec_type_mapper(erldns_pipeline:opts(), [dns:type()], nsec_type_mapper_fun()) ->
    erldns_pipeline:opts().
add_nsec_type_mapper(Opts, RecordTypes, Fun) when is_function(Fun, 2) ->
    Mappers0 = maps:get(nsec_type_mappers, Opts, #{}),
    Mappers1 = lists:foldl(fun(T, Acc) -> Acc#{T => Fun} end, Mappers0, RecordTypes),
    Opts#{nsec_type_mappers => Mappers1}.

-doc "`c:erldns_pipeline:call/2` callback.".
-spec call(dns:message(), erldns_pipeline:opts()) -> erldns_pipeline:return().
call(
    #dns_message{} = Msg,
    #{
        resolved := true,
        query_name := QName,
        query_type := QType,
        query_labels := QLabels,
        auth_zone := #zone{} = Zone,
        zonecut := Zonecut,
        nsec_type_mappers := Mappers,
        dnssec_authenticated_data := AD
    } = Opts
) ->
    RequestDnssec = erldns_edns:dnssec_ok(Msg),
    Opts1 = Opts#{dnssec => RequestDnssec},
    case RequestDnssec of
        false -> {Msg, Opts1};
        true -> {handle(Msg, Zone, QLabels, QName, QType, Zonecut, Mappers, AD), Opts1}
    end;
call(Msg, Opts) ->
    RequestDnssec = erldns_edns:dnssec_ok(Msg),
    {Msg, Opts#{dnssec => RequestDnssec}}.

-doc """
Get signed records from a zone.

Key records (DNSKEY, CDS, CDNSKEY) are signed with the key signing key, everything else with the
zone signing key. NS RRsets at delegation points, glue, and any other data occluded by a zone cut
are not authoritative in this zone and are left unsigned (RFC 4035 §2.2); the DS RRset at a cut is
the parent's own data and is signed like the rest.
""".
-spec get_signed_records(erldns:zone()) -> #{atom() => [dns:rr()]}.
get_signed_records(#zone{
    name = ZoneName, labels = ZLabels, records = Records, keysets = Keysets
}) ->
    Cuts = delegation_points(ZLabels, Records),
    {ZoneRecords, KeyRecords} = lists:partition(
        fun is_zone_record/1, authoritative_records(Cuts, Records)
    ),
    KeyRRSigRecords = lists:flatmap(key_rrset_signer(ZoneName, KeyRecords), Keysets),
    ZoneRRSigRecords = lists:flatmap(zone_rrset_signer(ZoneName, ZoneRecords), Keysets),
    #{key_rrsig_rrs => KeyRRSigRecords, zone_rrsig_rrs => ZoneRRSigRecords}.

-doc """
Get the signatures of one RRset of a zone.

Same rules as `get_signed_records/1`: the zone cuts are looked up in the zone cache,
where the rest of the zone is.
""".
-spec get_signed_zone_records(erldns:zone()) -> [dns:rr()].
get_signed_zone_records(#zone{records = Records} = Zone) ->
    ok = check_dnskey_rrset(Zone, Records),
    Position = rrset_position(Zone, Records),
    rrsig_for_zone_rrset(Zone, [RR || RR <- Records, is_authoritative(Position, RR)]).

%% Until the zone reloads, its keysets sign a DNSKEY RRset written on its own, which cannot validate
%% without one of their KSKs, and breaks RFC 4035 §2.2 with an algorithm that they do not sign with.
check_dnskey_rrset(
    #zone{name = ZoneName, keysets = [_ | _] = Keysets},
    [#dns_rr{type = ?DNS_TYPE_DNSKEY} | _] = Records
) ->
    Ksks = [{Tag, Alg} || #keyset{key_signing_key_tag = Tag, key_signing_alg = Alg} <- Keysets],
    Check = fun(#dns_rr{data = #dns_rrdata_dnskey{keytag = Tag, alg = Alg}}, {HasKsk, Unsigned}) ->
        IsKsk = lists:member({Tag, Alg}, Ksks),
        IsSigned = lists:keymember(Alg, #keyset.zone_signing_alg, Keysets),
        {HasKsk orelse IsKsk, [Alg || not IsSigned] ++ Unsigned}
    end,
    {HasKsk, Unsigned} = lists:foldl(Check, {false, []}, Records),
    case HasKsk of
        true ->
            ok;
        false ->
            KskTags = [Tag || {Tag, _} <- Ksks],
            Report = #{what => dnskey_rrset_without_ksk, zone => ZoneName, ksk_tags => KskTags},
            ?LOG_ERROR(Report, ?LOG_METADATA)
    end,
    case lists:usort(Unsigned) of
        [] ->
            ok;
        Algs ->
            Warning = #{
                what => dnskey_rrset_algorithm_not_signed, zone => ZoneName, algorithms => Algs
            },
            ?LOG_WARNING(Warning, ?LOG_METADATA)
    end;
check_dnskey_rrset(_, _) ->
    ok.

%% DNSKEY, CDS and CDNSKEY take the key signing key (RFC 7344 §4.1). DS is ordinary data of the
%% parent zone and takes the zone signing key like everything else.
is_zone_record(#dns_rr{type = Type}) ->
    (Type =/= ?DNS_TYPE_CDS) andalso
        (Type =/= ?DNS_TYPE_DNSKEY) andalso
        (Type =/= ?DNS_TYPE_CDNSKEY).

%% RFC 4035 §2.2: the NS RRset at a delegation point and the glue below it are not signed, and the
%% parent serves nothing else at or below a cut, so nothing there is signed either. The DS RRset at
%% the cut is the exception: it is the parent's statement about the child.
-spec authoritative_records(cuts(), [dns:rr()]) -> [dns:rr()].
authoritative_records(Cuts, Records) when map_size(Cuts) =:= 0 ->
    Records;
authoritative_records(Cuts, Records) ->
    [
        RR
     || #dns_rr{name = Name} = RR <- Records,
        is_authoritative(cut_position(Cuts, name_labels(Name)), RR)
    ].

-spec is_authoritative(position(), dns:rr()) -> boolean().
is_authoritative(none, _) -> true;
is_authoritative(at, #dns_rr{type = Type}) -> Type =:= ?DNS_TYPE_DS;
is_authoritative(below, _) -> false.

%% An NS RRset anywhere but the apex marks a zone cut.
-spec delegation_points(dns:labels(), [dns:rr()]) -> cuts().
delegation_points(ZLabels, Records) ->
    lists:foldl(
        fun
            (#dns_rr{name = Name, type = ?DNS_TYPE_NS}, Acc) ->
                case name_labels(Name) of
                    ZLabels -> Acc;
                    Labels -> Acc#{Labels => true}
                end;
            (_, Acc) ->
                Acc
        end,
        #{},
        Records
    ).

%% Where a name stands against the cuts. A cut under another cut is occluded by it, so an ancestor
%% cut decides first; the apex is never a cut, so authoritative names reach the root without a hit.
-spec cut_position(cuts(), dns:labels()) -> position().
cut_position(_, []) ->
    none;
cut_position(Cuts, [_ | Parent] = Labels) ->
    case cut_position(Cuts, Parent) of
        none when is_map_key(Labels, Cuts) -> at;
        none -> none;
        _ -> below
    end.

%% The same question for an RRset arriving on its own, against the cuts the cache holds at its
%% name and above it, and the RRset itself when it is an NS RRset below the apex.
-spec rrset_position(erldns:zone(), [dns:rr()]) -> position().
rrset_position(_, []) ->
    none;
rrset_position(#zone{labels = ZLabels} = Zone, [#dns_rr{name = Name, type = Type} | _]) ->
    Labels = name_labels(Name),
    case erldns_zone_cache:get_zonecut(Zone, Labels) of
        {Labels, _} -> at;
        {_, _} -> below;
        none when Type =:= ?DNS_TYPE_NS, Labels =/= ZLabels -> at;
        none -> none
    end.

-compile({inline, [name_labels/1]}).
-spec name_labels(dns:dname()) -> dns:labels().
name_labels(Name) ->
    dns_domain:split(dns_domain:to_lower(Name)).

-doc "Given a zone and a set of records, return the RRSIG records.".
-spec rrsig_for_zone_rrset(erldns:zone(), [dns:rr()]) -> [dns:rr()].
rrsig_for_zone_rrset(Zone, RRs) ->
    lists:flatmap(choose_signer_for_rrset(Zone#zone.name, RRs), Zone#zone.keysets).

-doc """
Return a function that can be used to sign the given records using the key signing key.

The function accepts a keyset, allowing the zone signing mechanism to iterate through available
keysets, applying the key signing key from each keyset.
""".
-spec key_rrset_signer(dns:dname(), [dns:rr()]) -> fun((erldns:keyset()) -> [dns:rr()]).
key_rrset_signer(ZoneName, RRs) ->
    fun(Keyset) ->
        Keytag = Keyset#keyset.key_signing_key_tag,
        Alg = Keyset#keyset.key_signing_alg,
        PrivateKey = Keyset#keyset.key_signing_key,
        Inception = Keyset#keyset.inception,
        Expiration = Keyset#keyset.valid_until,
        dns_sec:sign_rr(RRs, dns_domain:to_lower(ZoneName), Keytag, Alg, PrivateKey, #{
            inception => Inception, expiration => Expiration
        })
    end.

-doc """
Return a function that can be used to sign the given records using the zone signing key.

The function accepts a keyset, allowing the zone signing mechanism to iterate through available
keysets, applying the zone signing key from each keyset.
""".
-spec zone_rrset_signer(dns:dname(), [dns:rr()]) -> fun((erldns:keyset()) -> [dns:rr()]).
zone_rrset_signer(ZoneName, RRs) ->
    fun(Keyset) ->
        Keytag = Keyset#keyset.zone_signing_key_tag,
        Alg = Keyset#keyset.zone_signing_alg,
        PrivateKey = Keyset#keyset.zone_signing_key,
        Inception = Keyset#keyset.inception,
        Expiration = Keyset#keyset.valid_until,
        dns_sec:sign_rr(RRs, dns_domain:to_lower(ZoneName), Keytag, Alg, PrivateKey, #{
            inception => Inception, expiration => Expiration
        })
    end.

-doc """
Choose the appropriate signer function based on record types.

DNSKEY, CDS and CDNSKEY records should be signed with key-signing-key, others with zone-signing-key.
""".
-spec choose_signer_for_rrset(dns:dname(), [dns:rr()]) -> fun((erldns:keyset()) -> [dns:rr()]).
choose_signer_for_rrset(ZoneName, RRs) ->
    case requires_key_signing_key(RRs) of
        true ->
            key_rrset_signer(ZoneName, RRs);
        false ->
            zone_rrset_signer(ZoneName, RRs)
    end.

-doc """
Check if any record in the set requires key-signing-key for RRSIG.

DNSKEY, CDS and CDNSKEY records should be signed with key-signing-key.
""".
-spec requires_key_signing_key([dns:rr()]) -> boolean().
requires_key_signing_key(RRs) ->
    not lists:all(fun is_zone_record/1, RRs).

%%% Internal functions
-spec handle(Msg, Zone, QLabels, QName, QType, Zonecut, Mappers, AD) -> Return when
    Msg :: dns:message(),
    Zone :: erldns:zone(),
    QLabels :: dns:labels(),
    QName :: dns:dname(),
    QType :: dns:type(),
    Zonecut :: erldns_resolver:zonecut(),
    Mappers :: nsec_type_mappers(),
    AD :: boolean(),
    Return :: dns:message().
%% compact-denial-of-existence §3.5: Responses to explicit queries for NXNAME
handle(Msg, _, _, _, ?DNS_TYPE_NXNAME, _, _, _) ->
    Msg#dns_message{rc = ?DNS_RCODE_FORMERR, authority = []};
%% DNSSEC requested, zone unsigned, nothing to do
handle(Msg, #zone{keysets = []}, _, _, _, _, _, _) ->
    Msg;
%% A response the resolver could not build, SERVFAIL or an rcode a handler threw, denies nothing.
handle(#dns_message{rc = RC} = Msg, _, _, _, _, _, _, _) when
    RC =/= ?DNS_RCODE_NOERROR, RC =/= ?DNS_RCODE_NXDOMAIN
->
    Msg;
%% DNSSEC requested, zone signed: a referral is completed with the delegation's DS or its denial,
%% anything else is authoritative data and is signed as such.
handle(Msg, Zone, _, _, _, CutLabels, _, _) when is_list(CutLabels) ->
    handle_referral(Msg, Zone, CutLabels);
handle(Msg, Zone, QLabels, QName, QType, none, Mappers, AD) ->
    handle_authoritative(Msg, Zone, QLabels, QName, QType, Mappers, AD).

%% RFC 4035 §3.1.4: a referral carries the DS RRset and its RRSIG when the delegation is secure,
%% otherwise the NSEC at the delegation name proving there is no DS. The NS RRset stays unsigned
%% (§2.2), and nothing is derived from the QNAME: the parent holds no authoritative data below the
%% cut, so an NSEC there would either disclose occluded records or deny a name the child may own.
%% Any answers are CNAMEs from above the cut that led here, and are signed as usual.
-spec handle_referral(dns:message(), erldns:zone(), dns:labels()) -> dns:message().
handle_referral(#dns_message{answers = Answers, authority = Auths} = Msg, Zone, CutLabels) ->
    DelegationProof =
        case erldns_zone_cache:get_records_by_name_and_type(Zone, CutLabels, ?DNS_TYPE_DS) of
            [] -> nsec_at_delegation(Zone, CutLabels, delegation_types(false));
            DsRecords -> DsRecords ++ rrsigs_for_rrset(Zone, DsRecords)
        end,
    Msg1 = Msg#dns_message{
        answers = Answers ++ find_rrsigs(Zone, Answers),
        authority = Auths ++ DelegationProof
    },
    sign_unsigned(Msg1, Zone).

%% Owned by the lowercased delegation name, as canonical form wants.
-spec nsec_at_delegation(erldns:zone(), dns:labels(), [dns:type(), ...]) -> [dns:rr(), ...].
nsec_at_delegation(Zone, CutLabels, Types) ->
    sign_nsec(Zone, dns_domain:join(CutLabels), CutLabels, Types).

%% Pre-signed at zone load when the RRset came in with the zone, signed here otherwise.
-spec rrsigs_for_rrset(erldns:zone(), [dns:rr(), ...]) -> [dns:rr()].
rrsigs_for_rrset(Zone, RRs) ->
    case find_rrsigs(Zone, RRs) of
        [] -> rrsig_for_zone_rrset(Zone, RRs);
        RRSigs -> RRSigs
    end.

-spec handle_authoritative(Msg, Zone, QLabels, QName, QType, Mappers, AD) -> Return when
    Msg :: dns:message(),
    Zone :: erldns:zone(),
    QLabels :: dns:labels(),
    QName :: dns:dname(),
    QType :: dns:type(),
    Mappers :: nsec_type_mappers(),
    AD :: boolean(),
    Return :: dns:message().
%% No answers found, return NSEC.
handle_authoritative(#dns_message{answers = []} = Msg, Zone, QLabels, QName, QType, Mappers, AD) ->
    #dns_message{authority = MsgAuths} = Msg,
    #zone{labels = ZLabels} = Zone,
    ApexRRSigRRs = erldns_zone_cache:get_records_by_name_and_type(Zone, ZLabels, ?DNS_TYPE_RRSIG),
    SoaRRSigRecords = maybe_get_soa_rrsig_records(ApexRRSigRRs, MsgAuths),
    {Denial, [NsecRecord | NsecRRSigRecords]} = nsec_at_name(Zone, QLabels, QName, QType, Mappers),
    Auth = lists:append([MsgAuths, [NsecRecord], SoaRRSigRecords, NsecRRSigRecords]),
    Msg1 = Msg#dns_message{ad = AD, rc = denial_rcode(Msg, Denial), authority = Auth},
    Msg2 = sign_unsigned(Msg1, Zone),
    erldns_records:rewrite_soa_ttl(Msg2);
%% Answers ready and need signing
handle_authoritative(Msg, Zone, _, _, _, _, AD) ->
    ?LOG_DEBUG(#{what => dnssec_requested, name => Zone#zone.name}, ?LOG_METADATA),
    AnswerSignatures = find_rrsigs(Zone, Msg#dns_message.answers),
    AuthoritySignatures = find_rrsigs(Zone, Msg#dns_message.authority),
    Msg1 = Msg#dns_message{
        ad = AD,
        answers = Msg#dns_message.answers ++ AnswerSignatures,
        authority = Msg#dns_message.authority ++ AuthoritySignatures
    },
    Msg2 = sign_unsigned(Msg1, Zone),
    erldns_records:rewrite_soa_ttl(Msg2).

%% RFC 9824 §5.1: NXDOMAIN for a name that does not exist, if the query sets CO.
-spec denial_rcode(dns:message(), denial()) -> dns:rcode().
denial_rcode(Msg, nxdomain) ->
    case erldns_edns:compact_answers(Msg) of
        true -> ?DNS_RCODE_NXDOMAIN;
        false -> ?DNS_RCODE_NOERROR
    end;
denial_rcode(_, nodata) ->
    ?DNS_RCODE_NOERROR.

% Find RRSIG record in Apex RRSIG records covering SOA record,
% but only if SOA is in the Authority Section to begin with
-spec maybe_get_soa_rrsig_records([dns:rr()], [dns:rr()]) -> [dns:rr()].
maybe_get_soa_rrsig_records(ApexRRSigRecords, MsgAuths) ->
    case lists:any(fun erldns_records:is_soa/1, MsgAuths) of
        true -> lists:filter(fun erldns_records:is_soa_rrsig/1, ApexRRSigRecords);
        false -> []
    end.

% Find all RRSIG records that cover the records in the provided record list.
-spec find_rrsigs(erldns:zone(), [dns:rr()]) -> [dns:rr()].
find_rrsigs(Zone, MessageRecords) ->
    UniqueLookups = find_unique_lookups(MessageRecords),
    lists:flatmap(
        fun(#dns_rr{name = Name, type = Type}) ->
            NamedRRSigs = erldns_zone_cache:get_records_by_name_and_type(
                Zone, Name, ?DNS_TYPE_RRSIG
            ),
            lists:filter(erldns_records:match_type_covered(Type), NamedRRSigs)
        end,
        UniqueLookups
    ).

-spec find_unique_lookups([dns:rr()]) -> [dns:rr()].
find_unique_lookups(MessageRecords) ->
    lists:usort(
        fun(#dns_rr{name = N1, type = T1}, #dns_rr{name = N2, type = T2}) ->
            (N1 < N2) orelse (N1 =:= N2 andalso T1 =< T2)
        end,
        MessageRecords
    ).

-spec sign_unsigned(dns:message(), erldns:zone()) -> dns:message().
sign_unsigned(Message, Zone) ->
    UnsignedAnswers = find_unsigned_records(Message#dns_message.answers),
    AnswerSignatures = rrsig_for_zone_rrset(Zone, UnsignedAnswers),
    Message#dns_message{answers = Message#dns_message.answers ++ AnswerSignatures}.

-spec find_unsigned_records([dns:rr()]) -> [dns:rr()].
find_unsigned_records(Records) ->
    lists:filter(
        fun(RR) ->
            (RR#dns_rr.type =/= ?DNS_TYPE_RRSIG) andalso
                (lists:filter(
                    erldns_records:match_name_and_type(RR#dns_rr.name, ?DNS_TYPE_RRSIG), Records
                ) =:= [])
        end,
        Records
    ).

%% compact-denial-of-existence-07: the NSEC denying the QTYPE at the QNAME, with its RRSIG. The
%% bitmap holds the types found exactly at the QNAME, wildcard included, without walking towards the
%% root; NXNAME when the name does not exist; and at a delegation point only what the parent owns
%% there. The literal lists are in ascending type-code order (RRSIG=46 < NSEC=47 < NXNAME=128), as
%% the bitmap requires.
-spec nsec_at_name(erldns:zone(), dns:labels(), dns:dname(), dns:type(), nsec_type_mappers()) ->
    {denial(), [dns:rr(), ...]}.
nsec_at_name(Zone, QLabels, QName, QType, Mappers) ->
    case erldns_zone_cache:get_records_by_name_resolved(Zone, QLabels) of
        ent ->
            {nodata, sign_nsec(Zone, QName, QLabels, [?DNS_TYPE_RRSIG, ?DNS_TYPE_NSEC])};
        nxdomain ->
            Types = [?DNS_TYPE_RRSIG, ?DNS_TYPE_NSEC, ?DNS_TYPE_NXNAME],
            {nxdomain, sign_nsec(Zone, QName, QLabels, Types)};
        {_, Records} ->
            case is_delegation_point(Zone, QLabels, Records) of
                true ->
                    Secure = lists:any(erldns_records:match_type(?DNS_TYPE_DS), Records),
                    {nodata, nsec_at_delegation(Zone, QLabels, delegation_types(Secure))};
                false ->
                    Types = map_nsec_rr_types(QType, types_covered_from_records(Records), Mappers),
                    {nodata, sign_nsec(Zone, QName, QLabels, Types)}
            end
    end.

-spec sign_nsec(erldns:zone(), dns:dname(), dns:labels(), [dns:type(), ...]) -> [dns:rr(), ...].
sign_nsec(Zone, Name, Labels, Types) ->
    Nsec = nsec(Zone, Name, Labels, Types),
    [Nsec | rrsig_for_zone_rrset(Zone, [Nsec])].

%% The NSEC owned by Name, at the zone's negative TTL.
-spec nsec(erldns:zone(), dns:dname(), dns:labels(), [dns:type(), ...]) -> dns:rr().
nsec(#zone{authority = [Soa | _]} = Zone, Name, Labels, Types) ->
    #dns_rr{
        name = Name,
        type = ?DNS_TYPE_NSEC,
        ttl = minimum_soa_ttl(Soa),
        data = #dns_rrdata_nsec{next_dname = next_dname(Name, Labels, Zone), types = Types}
    }.

types_covered_from_records(RecordsAtName) ->
    TypesCovered = lists:map(fun(RR) -> RR#dns_rr.type end, RecordsAtName),
    lists:usort([?DNS_TYPE_RRSIG, ?DNS_TYPE_NSEC | TypesCovered]).

%% Only a DS query reaches this zone's data at a cut (see `m:erldns_resolver`); any other name
%% at or below one is a referral, so the records at the name tell.
is_delegation_point(#zone{labels = ZLabels}, QLabels, RecordsAtName) ->
    lists:any(fun erldns_records:is_ns/1, RecordsAtName) andalso
        not dns_domain:are_equal_labels(ZLabels, QLabels).

%% RFC 4034 §4.1.2: at a delegation point the parent holds NS and, when the delegation is secure,
%% DS. Glue and anything else stored at the name is not this zone's data and is not advertised.
%% Type codes in ascending order (NS=2 < DS=43 < RRSIG=46 < NSEC=47), as the bitmap requires.
-spec delegation_types(boolean()) -> [dns:type(), ...].
delegation_types(true) -> [?DNS_TYPE_NS, ?DNS_TYPE_DS, ?DNS_TYPE_RRSIG, ?DNS_TYPE_NSEC];
delegation_types(false) -> [?DNS_TYPE_NS, ?DNS_TYPE_RRSIG, ?DNS_TYPE_NSEC].

%% Widen the NSEC type bitmap for any custom record types present at the name, using the mappers
%% frozen into the pipeline opts by extension pipes (see `add_nsec_type_mapper/3`).
-spec map_nsec_rr_types(dns:type(), [dns:type()], nsec_type_mappers()) -> [dns:type()].
map_nsec_rr_types(_QType, Types, Mappers) when map_size(Mappers) =:= 0 ->
    Types;
map_nsec_rr_types(QType, Types, Mappers) ->
    lists:usort(
        lists:flatmap(
            fun(Type) ->
                case Mappers of
                    #{Type := Fun} -> Fun(Type, QType);
                    _ -> [Type]
                end
            end,
            Types
        )
    ).

%% RFC 9824 §3.1: the NSEC Next Domain Name is the immediate lexicographic successor of the QNAME,
%% formed by prepending a label holding a single zero octet. That costs two octets on the wire,
%% which a QNAME sitting at the 255-octet ceiling cannot afford, so fall back to the successor
%% ladder of RFC 4471 §3.1.2.
-spec next_dname(dns:dname(), dns:labels(), erldns:zone()) -> dns:dname().
next_dname(QName, QLabels, #zone{labels = ZLabels, name = ZoneName}) ->
    case name_wire_size(QLabels) of
        Size when Size =< 253 ->
            <<?NEXT_DNAME_PART/binary, ".", QName/binary>>;
        Size ->
            Depth = length(QLabels) - length(ZLabels),
            case successor_labels(QLabels, Size, Depth) of
                apex -> ZoneName;
                Labels -> dns_domain:join(Labels)
            end
    end.

-spec name_wire_size(dns:labels()) -> pos_integer().
name_wire_size(Labels) ->
    lists:foldl(fun(Label, Acc) -> Acc + byte_size(Label) + 1 end, 1, Labels).

%% RFC 4471 §3.1.2 steps 2-4: the smallest name sorting after N and after every name below it.
%%
%% Step 4 deviates deliberately. The RFC loops back to step 2, whose guard ("N is one octet shorter
%% than the maximum DNS name length") can no longer hold once a 64-octet label has been dropped, so
%% the RFC falls through to step 3 and returns a name past the true successor: for
%% `<0xff x63>.bar.<rest>' it yields `bas.<rest>', though `barx.<rest>' sorts inside that span and
%% is representable. Applying step 2's action here instead yields `bar\000.<rest>', the true
%% immediate representable successor, keeping the span empty. RFC 4471 is Experimental and predates
%% RFC 8198 by eleven years.
%%
%% `Depth' is how many labels below the zone apex the name currently sits, and it bounds the
%% ascent. Growing the left-most label of the apex itself would name a sibling of the zone, and the
%% Next Domain Name is a name in this zone (RFC 4034 §4.1.1). At the apex, that section's rule for
%% the last NSEC of a zone applies instead, and the answer is the apex.
-spec successor_labels(dns:labels(), pos_integer(), pos_integer()) -> dns:labels() | apex.
successor_labels([Label | Rest], Size, Depth) when 0 < Depth ->
    LabelSize = byte_size(Label),
    case label_successor(Label, LabelSize, Size) of
        max when 1 < Depth ->
            successor_labels(Rest, Size - LabelSize - 1, Depth - 1);
        max ->
            apex;
        Successor when is_binary(Successor) ->
            [Successor | Rest]
    end;
successor_labels(_, _, _) ->
    apex.

%% RFC 4471 §3.1.2 steps 2 and 3: grow the label by an octet of the minimum sort value where both
%% it and the name have the room, otherwise increment it in place. `max' when neither is possible.
-spec label_successor(dns:label(), non_neg_integer(), pos_integer()) -> dns:label() | max.
label_successor(Label, LabelSize, NameSize) when LabelSize =< 62, NameSize =< 254 ->
    <<Label/binary, 0>>;
label_successor(Label, LabelSize, _NameSize) ->
    increment_label(Label, LabelSize).

%% RFC 4471 §3.1.2 step 3: increment the right-most octet below the maximum sort value and drop
%% everything to its right. Uppercase US-ASCII is skipped because canonical order compares names
%% lowercased (RFC 4034 §6.1), so 0x41-0x5a never occur in a canonical name and the successor of
%% $@ is $[. QName arrives lowercased, so that is the only skip that can arise.
-spec increment_label(dns:label(), non_neg_integer()) -> dns:label() | max.
increment_label(_, 0) ->
    max;
increment_label(Label, Pos) ->
    Prev = Pos - 1,
    case Label of
        <<_:Prev/binary, 16#ff, _/binary>> ->
            increment_label(Label, Prev);
        <<Prefix:Prev/binary, $@, _/binary>> ->
            <<Prefix/binary, $[>>;
        <<Prefix:Prev/binary, Octet, _/binary>> ->
            <<Prefix/binary, (Octet + 1)>>
    end.

-compile({inline, [minimum_soa_ttl/1]}).
-spec minimum_soa_ttl(dns:rr()) -> dns:ttl().
minimum_soa_ttl(#dns_rr{type = ?DNS_TYPE_SOA, ttl = Rec, data = #dns_rrdata_soa{minimum = Min}}) ->
    erlang:min(Min, Rec).
