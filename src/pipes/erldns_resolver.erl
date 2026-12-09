-module(erldns_resolver).
-moduledoc """
Resolve a DNS query.

Assumes that the DNS message contains exactly one query.

## Pipeline options

On a resolution the resolver sets:

- `auth_zone`, the `#zone{}` that answered;
- `query_name_lookup`, what the zone holds at the query name, as
  `erldns_zone_cache:get_records_by_name_resolved/2` returns it, or `none` when the name was not
  looked up because it is at or below a zone cut. Later pipes that answer from the records at the
  name can take them from here rather than search the zone again;
- `zonecut`, see below.

## Referrals

A name at or below a zone cut is answered with a referral (RFC 1034 §4.3.2): the delegation's NS
RRset in the authority section, the CNAMEs followed to get there in the answer section, and nothing
from below the cut. The delegation is put in the pipeline opts as `zonecut`, the labels of its name
or `none` for an authoritative answer, so that later pipes such as `m:erldns_dnssec` know what the
response refers to without inferring it from the message. A DS query for the delegation name itself
is answered by this zone, whose data the DS RRset is (RFC 4035 §3.1.4.1).

## Additional section

The A and AAAA records of the NS and MX targets in the answer and authority sections go in the
additional section (RFC 1034 §4.3.2 step 6), for targets at or below the apex of the zone that
answers only: its own records and glue, or those of a zone hosted below it. A target outside the
apex gets none, even from another zone in the cache, as a resolver would drop them (RFC 5452 §6).

## Minimal answers to ANY

ANY at a name that owns records is answered as RFC 8482 §4.2 describes, with a single
`HINFO "RFC8482" ""` and Extended DNS Error 21 (Not Supported), instead of every record at the
name. A name that owns a CNAME is still answered with it, and one that owns an HINFO RRset with
that RRset (§6). `m:erldns_dnssec` signs the HINFO when the query sets DO.

By default this applies over UDP only: a TCP client cannot spoof its address, so it cannot turn an
ANY query into an amplification attack.

```erlang
{erldns, [
    {minimal_any, #{
        udp => true, %% Answer ANY minimally over UDP (default: true)
        tcp => false, %% Answer ANY minimally over TCP (default: false)
        hinfo_ttl => 3600 %% TTL of the HINFO (default: 3600)
    }}
]}
```

## Telemetry events

### `[erldns, pipeline, resolver, error]`

Emitted when the resolver pipe catches an error: either a thrown `{error, rcode, RCODE}`
or an exception (mapped to SERVFAIL).

- **Measurements:** `#{count => 1}`
- **Metadata:** `#{rc => dns:rcode()}`
""".

-include_lib("dns_erlang/include/dns.hrl").
-include_lib("kernel/include/logger.hrl").
-include_lib("erldns/include/erldns.hrl").

-ifdef(TEST).
-export([resolve_authoritative/7]).
-endif.

-define(MAX_RESOLUTION_DEPTH, 32).
-define(DEFAULT_HINFO_TTL, 3600).

-behaviour(erldns_pipeline).

-export([prepare/1, call/2, deps/0]).

-define(LOG_METADATA, #{domain => [erldns, pipeline, resolver]}).

-doc "The delegation a response refers to, as the labels of its name, or `none`.".
-type zonecut() :: none | dns:labels().

-doc "What the zone holds at the query name, or `none` when it was not looked up.".
-type query_name_lookup() :: none | erldns_zone_cache:resolved_records().
-export_type([zonecut/0, query_name_lookup/0]).

%% What resolving one name yields: an answer, or a CNAME chain to continue from, with the CNAME
%% RRset already appended to the answer section.
-type resolution() :: dns:message() | {cname, dns:message(), [dns:rr(), ...]}.

-doc "`c:erldns_pipeline:deps/0` callback.".
-spec deps() -> erldns_pipeline:deps().
deps() ->
    #{
        prerequisites => [erldns_edns, erldns_questions],
        dependents => [erldns_sorter, erldns_section_counter]
    }.

-doc "`c:erldns_pipeline:prepare/1` callback.".
-spec prepare(erldns_pipeline:opts()) -> erldns_pipeline:opts().
prepare(Opts) ->
    MinimalAny = minimal_any_config(),
    Opts#{
        auth_zone => zone_not_found,
        query_name_lookup => none,
        zonecut => none,
        minimal_any => MinimalAny
    }.

-doc "`c:erldns_pipeline:call/2` callback.".
-spec call(dns:message(), erldns_pipeline:opts()) -> erldns_pipeline:return().
call(Msg, #{resolved := false, query_labels := QLabels, query_type := QType} = Opts) ->
    %% Search the available zones for the zone which is the nearest ancestor to QLabels
    case erldns_zone_cache:get_authoritative_zone(QLabels, QType) of
        #zone{} = Zone ->
            #dns_message{questions = [#dns_query{name = QName}]} = Msg,
            MinimalAny = minimal_any(QType, Opts),
            {Msg1, Zonecut, Lookup} = resolve(Msg, Zone, QLabels, QName, QType, MinimalAny),
            Msg2 = complete_response(Msg1),
            Opts1 = Opts#{
                auth_zone => Zone,
                query_name_lookup => Lookup,
                zonecut => Zonecut,
                resolved => true
            },
            {Msg2, Opts1};
        Error when Error =:= not_authoritative; Error =:= zone_not_found ->
            Msg1 = Msg#dns_message{
                aa = false, rc = ?DNS_RCODE_REFUSED, answers = [], authority = []
            },
            Msg2 = optionally_add_root_hints(Msg1),
            complete_response(Msg2)
    end;
call(Msg, _) ->
    Msg.

%% The transports that answer ANY minimally, each with the TTL of the HINFO it answers with.
-spec minimal_any_config() -> #{erldns_pipeline:transport() => dns:ttl()}.
minimal_any_config() ->
    Config = application:get_env(erldns, minimal_any, #{}),
    Transports = maps:merge(#{udp => true, tcp => false}, maps:with([udp, tcp], Config)),
    TTL =
        case Config of
            #{hinfo_ttl := Value} when is_integer(Value), 0 =< Value -> Value;
            _ -> ?DEFAULT_HINFO_TTL
        end,
    #{Transport => TTL || Transport := true <- Transports}.

%% The TTL of the HINFO that answers ANY over the query's transport, or false to answer in full.
-spec minimal_any(dns:type(), erldns_pipeline:opts()) -> false | dns:ttl().
minimal_any(?DNS_TYPE_ANY, #{transport := Transport, minimal_any := MinimalAny}) ->
    maps:get(Transport, MinimalAny, false);
minimal_any(_, _) ->
    false.

%% Start the resolution process on the given question. Assumes only one question. Whatever the
%% request carried in its answer and authority sections is not ours to answer with.
%% Handlers can escape the control flow by throwing `{error, rcode, RCODE}`.
-spec resolve(Msg, Zone, QLabels, QName, QType, MinimalAny) ->
    {Msg, zonecut(), query_name_lookup()}
when
    Msg :: dns:message(),
    Zone :: erldns:zone(),
    QLabels :: dns:labels(),
    QName :: dns:dname(),
    QType :: dns:type(),
    MinimalAny :: false | dns:ttl().
resolve(Msg0, Zone, QLabels, QName, QType, MinimalAny) ->
    %% Answers start from NOERROR: NODATA and wildcard answers set no RCODE of their own.
    Msg = Msg0#dns_message{rc = ?DNS_RCODE_NOERROR, answers = [], authority = []},
    try
        {Msg1, Zonecut, Lookup} =
            resolve_authoritative(Msg, Zone, QLabels, QName, QType, [], ?MAX_RESOLUTION_DEPTH),
        Msg2 = minimal_answer(Msg1, Zonecut, MinimalAny),
        {additional_processing(Msg2, Zone), Zonecut, Lookup}
    catch
        throw:{error, rcode, RC} ->
            telemetry:execute([erldns, pipeline, resolver, error], #{count => 1}, #{rc => RC}),
            {Msg#dns_message{aa = false, rc = RC}, none, none};
        Class:Reason:Stacktrace ->
            ?LOG_ERROR(
                #{
                    what => resolve_error,
                    dns_message => Msg,
                    class => Class,
                    reason => Reason,
                    stacktrace => Stacktrace
                },
                ?LOG_METADATA
            ),
            telemetry:execute([erldns, pipeline, resolver, error], #{count => 1}, #{
                rc => ?DNS_RCODE_SERVFAIL
            }),
            {Msg#dns_message{aa = false, rc = ?DNS_RCODE_SERVFAIL}, none, none}
    end.

%% RFC 8482 §4.2: the records at the name answering ANY give way to one HINFO, the name's own if it
%% has one (§6). A CNAME already answers alone.
-spec minimal_answer(dns:message(), zonecut(), false | dns:ttl()) -> dns:message().
minimal_answer(Msg, _, false) ->
    Msg;
minimal_answer(#dns_message{answers = [#dns_rr{name = Owner} | _] = Answers} = Msg, none, TTL) ->
    case lists:any(fun erldns_records:is_cname/1, Answers) of
        true ->
            Msg;
        false ->
            HInfo = hinfo(Owner, TTL, Answers),
            Msg1 = Msg#dns_message{answers = HInfo},
            erldns_edns:add_option(Msg1, #dns_opt_ede{info_code = ?DNS_EDE_NOT_SUPPORTED})
    end;
minimal_answer(Msg, _, _) ->
    Msg.

-spec hinfo(dns:dname(), dns:ttl(), [dns:rr()]) -> [dns:rr(), ...].
hinfo(Owner, TTL, Answers) ->
    case lists:filter(erldns_records:match_type(?DNS_TYPE_HINFO), Answers) of
        [] ->
            Data = #dns_rrdata_hinfo{cpu = ~"RFC8482", os = ~""},
            [#dns_rr{name = Owner, type = ?DNS_TYPE_HINFO, ttl = TTL, data = Data}];
        HInfo ->
            HInfo
    end.

%% RFC 1034 §4.3.2 step 3b: a name at or below a zone cut takes the query out of this zone's data
%% and is referred to the delegation before anything stored there is looked at. A DS query for the
%% delegation name itself stays: the DS RRset is the parent's (RFC 4035 §3.1.4.1). Also returns
%% what the zone holds at QLabels, or none when the name was not looked up.
-spec resolve_authoritative(Msg, Zone, QLabels, QName, QType, CnameChain, Depth) -> Return when
    Msg :: dns:message(),
    Zone :: erldns:zone(),
    QLabels :: dns:labels(),
    QName :: dns:dname(),
    QType :: dns:type(),
    CnameChain :: [dns:rr()],
    Depth :: non_neg_integer(),
    Return :: {dns:message(), zonecut(), query_name_lookup()}.
resolve_authoritative(Msg, Zone, QLabels, QName, QType, CnameChain, Depth) ->
    case erldns_zone_cache:get_zonecut(Zone, QLabels) of
        {QLabels, _} when QType =:= ?DNS_TYPE_DS ->
            resolve_name(Msg, Zone, QLabels, QName, QType, CnameChain, Depth);
        {CutLabels, NSRecords} ->
            Referral = Msg#dns_message{
                aa = false, rc = ?DNS_RCODE_NOERROR, authority = NSRecords
            },
            {Referral, CutLabels, none};
        none ->
            resolve_name(Msg, Zone, QLabels, QName, QType, CnameChain, Depth)
    end.

%% An SOA was found, thus we are authoritative and have the zone.
%%
%% Step 3: Match records
-spec resolve_name(Msg, Zone, QLabels, QName, QType, CnameChain, Depth) -> Return when
    Msg :: dns:message(),
    Zone :: erldns:zone(),
    QLabels :: dns:labels(),
    QName :: dns:dname(),
    QType :: dns:type(),
    CnameChain :: [dns:rr()],
    Depth :: non_neg_integer(),
    Return :: {dns:message(), zonecut(), query_name_lookup()}.
resolve_name(Msg, _, _, _, _, _, 0) ->
    ?LOG_ERROR(
        #{
            what => max_resolution_depth_exceeded,
            dns_message => Msg,
            class => error,
            max_depth => ?MAX_RESOLUTION_DEPTH,
            warning => "Possible infinite loop"
        },
        ?LOG_METADATA
    ),
    {Msg#dns_message{aa = true, rc = ?DNS_RCODE_SERVFAIL}, none, none};
resolve_name(Msg, Zone, QLabels, QName, QType, CnameChain, Depth) ->
    Lookup = erldns_zone_cache:get_records_by_name_resolved(Zone, QLabels),
    case Lookup of
        nxdomain when [] =:= CnameChain ->
            Msg1 = Msg#dns_message{
                aa = true, rc = ?DNS_RCODE_NXDOMAIN, authority = Zone#zone.authority
            },
            {Msg1, none, Lookup};
        nxdomain ->
            % CNAME chain target doesn't exist, but the CNAME was valid: NOERROR + SOA
            Msg1 = Msg#dns_message{
                aa = true, rc = ?DNS_RCODE_NOERROR, authority = Zone#zone.authority
            },
            {Msg1, none, Lookup};
        ent ->
            Msg1 = Msg#dns_message{
                aa = true, rc = ?DNS_RCODE_NOERROR, authority = Zone#zone.authority
            },
            {Msg1, none, Lookup};
        {exact, Records} ->
            Resolution = exact_match_resolution(Msg, Zone, QType, CnameChain, Records),
            follow(Resolution, Zone, QType, CnameChain, Depth, Lookup);
        {wildcard, Records} ->
            Resolution = best_match_resolution(
                Msg, Zone, QLabels, QName, QType, CnameChain, Records
            ),
            follow(Resolution, Zone, QType, CnameChain, Depth, Lookup)
    end.

%% Continue a CNAME chain at its target when that is under this zone's apex and the zone cache
%% knows the name (same rules as is_in_any_zone/1); the suffix check first skips the cache walk
%% for a target out of bailiwick. Otherwise the chain ends with what has been collected. Lookup is
%% what this hop found at its name, which a later hop's does not replace.
-spec follow(Resolution, Zone, QType, CnameChain, Depth, Lookup) -> Return when
    Resolution :: resolution(),
    Zone :: erldns:zone(),
    QType :: dns:type(),
    CnameChain :: [dns:rr()],
    Depth :: non_neg_integer(),
    Lookup :: erldns_zone_cache:resolved_records(),
    Return :: {dns:message(), zonecut(), query_name_lookup()}.
follow({cname, Msg, [CnameRecord | _] = CnameRecords}, Zone, QType, CnameChain, Depth, Lookup) ->
    Name = CnameRecord#dns_rr.data#dns_rrdata_cname.dname,
    Labels = dns_domain:split(Name),
    maybe
        true ?= lists:suffix(Zone#zone.labels, Labels),
        true ?= erldns_zone_cache:is_in_any_zone(Labels),
        {Msg1, Zonecut, _} = resolve_authoritative(
            Msg, Zone, Labels, Name, QType, CnameRecords ++ CnameChain, Depth - 1
        ),
        {Msg1, Zonecut, Lookup}
    else
        _ ->
            {Msg, none, Lookup}
    end;
follow(#dns_message{} = Msg, _, _, _, _, Lookup) ->
    {Msg, none, Lookup}.

%% Determine if there is a CNAME anywhere in the records with the given QName.
-spec exact_match_resolution(
    Message :: dns:message(),
    Zone :: erldns:zone(),
    QType :: dns:type(),
    CnameChain :: [dns:rr()],
    MatchedRecords :: [dns:rr()]
) ->
    resolution().
exact_match_resolution(Message, Zone, QType, CnameChain, MatchedRecords) ->
    case lists:filter(fun erldns_records:is_cname/1, MatchedRecords) of
        [] ->
            % No CNAME records found in the record set for the QName
            resolve_exact_match(Message, Zone, QType, MatchedRecords);
        CnameRecords ->
            % CNAME records found in the record set for the QName
            resolve_exact_match_with_cname(Message, QType, CnameChain, CnameRecords)
    end.

%% No CNAME at the name: answer the records of the QTYPE, or NODATA with the SOA. Any zone cut was
%% met in resolve_authoritative/7, so an NS RRset here is the apex one and a DS is this zone's own.
-spec resolve_exact_match(
    Message :: dns:message(),
    Zone :: erldns:zone(),
    QType :: dns:type(),
    MatchedRecords :: [dns:rr()]
) ->
    dns:message().
resolve_exact_match(Message, Zone, QType, MatchedRecords) ->
    % Custom record types (URL/POOL) are synthesized by pipeline stages after the resolver, so the
    % resolver only matches the qtype against the zone records and returns NODATA otherwise.
    ExactTypeMatches =
        case QType of
            ?DNS_TYPE_ANY ->
                MatchedRecords;
            _ ->
                lists:filter(erldns_records:match_type(QType), MatchedRecords)
        end,
    case ExactTypeMatches of
        [] ->
            Message#dns_message{aa = true, authority = Zone#zone.authority};
        _ ->
            Message#dns_message{
                aa = true,
                rc = ?DNS_RCODE_NOERROR,
                answers = Message#dns_message.answers ++ ExactTypeMatches
            }
    end.

-spec resolve_exact_match_with_cname(
    Message :: dns:message(),
    QType :: dns:type(),
    CnameChain :: [dns:rr()],
    CnameRecords :: [dns:rr(), ...]
) ->
    resolution().
%% The request was for the CNAME itself, or for ANY, which means "all records at this name":
%% the CNAME is the answer and the chain is not followed.
resolve_exact_match_with_cname(Message, QType, _CnameChain, CnameRecords) when
    QType =:= ?DNS_TYPE_CNAME; QType =:= ?DNS_TYPE_ANY
->
    Message#dns_message{aa = true, answers = Message#dns_message.answers ++ CnameRecords};
%% Otherwise follow the chain, unless it loops back on itself.
resolve_exact_match_with_cname(Message, _QType, CnameChain, [CnameRecord | _] = CnameRecords) ->
    case lists:member(CnameRecord, CnameChain) of
        true ->
            % Indicates a CNAME loop. The response code is a SERVFAIL in this case.
            Message#dns_message{aa = true, rc = ?DNS_RCODE_SERVFAIL};
        false ->
            Msg1 = Message#dns_message{
                aa = true, answers = Message#dns_message.answers ++ CnameRecords
            },
            {cname, Msg1, CnameRecords}
    end.

-spec best_match_resolution(
    Message :: dns:message(),
    Zone :: erldns:zone(),
    QLabels :: dns:labels(),
    QName :: dns:dname(),
    QType :: dns:type(),
    CnameChain :: [dns:rr()],
    BestMatchRecords :: [dns:rr()]
) ->
    resolution().
best_match_resolution(Message, Zone, QLabels, QName, QType, CnameChain, BestMatchRecords) ->
    % There was no exact match for the QName,
    % so we use the best matches that were returned by the
    % get_records_by_name_wildcard_strict() function.
    ReferralRecords = lists:filter(fun erldns_records:is_ns/1, BestMatchRecords),
    case ReferralRecords of
        [] ->
            % There were no NS records in the best matches.
            resolve_best_match(Message, Zone, QName, QType, CnameChain, BestMatchRecords);
        _ ->
            % There were NS records in the best matches, so this is a referral.
            resolve_best_match_referral(
                Message, Zone, QLabels, QType, CnameChain, BestMatchRecords, ReferralRecords
            )
    end.

%% There is no referral, so check to see if there is a wildcard.
%%
%% If there is a wildcard present,
%% then the resolver needs to continue to handle various possible types.
%%
%% If there is no wildcard present and the qname matches the original question then return NXDOMAIN.
%%
%% If there is no wildcard present and the qname does not match the original question
%% then return NOERROR and include root hints in the additional section if necessary.
-spec resolve_best_match(
    Message :: dns:message(),
    Zone :: erldns:zone(),
    QName :: dns:dname(),
    QType :: dns:type(),
    CnameChain :: [dns:rr()],
    BestMatchRecords :: [dns:rr()]
) ->
    resolution().
resolve_best_match(Message, Zone, QName, QType, CnameChain, BestMatchRecords) ->
    case lists:any(erldns_records:match_wildcard(), BestMatchRecords) of
        true ->
            % It's a wildcard match
            CnameRecords = lists:filter(fun erldns_records:is_cname/1, BestMatchRecords),
            ReplaceNames = lists:map(erldns_records:replace_name(QName), CnameRecords),
            resolve_best_match_with_wildcard(
                Message, Zone, QName, QType, CnameChain, BestMatchRecords, ReplaceNames
            );
        false ->
            % It's not a wildcard
            #dns_message{questions = [#dns_query{name = QuestionName} | _]} = Message,
            % TODO this logic can be moved up higher in processing potentially.
            case dns_domain:are_equal(QName, QuestionName) of
                true ->
                    % We are authoritative but there is no match on name and type,
                    % so respond with NXDOMAIN
                    Message#dns_message{
                        rc = ?DNS_RCODE_NXDOMAIN,
                        authority = Zone#zone.authority,
                        aa = true
                    };
                false ->
                    % This happens when we have a CNAME to an out-of-balliwick hostname and the
                    % query is for something other than CNAME.
                    % Note that the response is still NOERROR here.
                    %
                    % In the dnstest suite, this is hit by cname_to_unauth_any (and others)
                    optionally_add_root_hints(Message)
            end
    end.

-spec resolve_best_match_with_wildcard(
    Message :: dns:message(),
    Zone :: erldns:zone(),
    QName :: dns:dname(),
    QType :: dns:type(),
    CnameChain :: [dns:rr()],
    BestMatchRecords :: [dns:rr()],
    CnameRecords :: [dns:rr()]
) ->
    resolution().
resolve_best_match_with_wildcard(Message, Zone, QName, QType, _CnameChain, MatchedRecords, []) ->
    % Handle best match resolving with a wildcard name in the zone.
    TypeMatchedRecords =
        case QType of
            ?DNS_TYPE_ANY ->
                MatchedRecords;
            _ ->
                lists:filter(erldns_records:match_type(QType), MatchedRecords)
        end,
    ReplacementNameFun = erldns_records:replace_name(QName),
    case lists:map(ReplacementNameFun, TypeMatchedRecords) of
        [] ->
            % There is no exact type matches for the original qtype,
            % potentially upcoming pipelines will extend
            Message#dns_message{aa = true, authority = Zone#zone.authority};
        TypeMatches ->
            % There is an exact type match
            Message#dns_message{aa = true, answers = Message#dns_message.answers ++ TypeMatches}
    end;
resolve_best_match_with_wildcard(
    Message, _Zone, _QName, QType, CnameChain, _BestMatchRecords, CnameRecords
) ->
    % It is a wildcard CNAME
    resolve_best_match_with_wildcard_cname(Message, QType, CnameChain, CnameRecords).

% Handle the case where the wildcard is a CNAME in the zone.
% If the QType was CNAME or ANY then answer, as for an exact match, otherwise determine if the
% CNAME should be followed
-spec resolve_best_match_with_wildcard_cname(
    Message :: dns:message(),
    QType :: dns:type(),
    CnameChain :: [dns:rr()],
    CnameRecords :: [dns:rr(), ...]
) ->
    resolution().
resolve_best_match_with_wildcard_cname(Message, QType, _CnameChain, CnameRecords) when
    QType =:= ?DNS_TYPE_CNAME; QType =:= ?DNS_TYPE_ANY
->
    Message#dns_message{aa = true, answers = Message#dns_message.answers ++ CnameRecords};
resolve_best_match_with_wildcard_cname(
    Message, _QType, CnameChain, [CnameRecord | _] = CnameRecords
) ->
    % There should only be one CNAME. Multiple CNAMEs kill unicorns.
    case lists:member(CnameRecord, CnameChain) of
        true ->
            % Indicates CNAME loop
            Message#dns_message{aa = true, rc = ?DNS_RCODE_SERVFAIL};
        false ->
            % Follow the CNAME
            Msg1 = Message#dns_message{
                aa = true, answers = Message#dns_message.answers ++ CnameRecords
            },
            {cname, Msg1, CnameRecords}
    end.

% There are referral records
-spec resolve_best_match_referral(
    Message :: dns:message(),
    Zone :: erldns:zone(),
    QLabels :: dns:labels(),
    QType :: dns:type(),
    CnameChain :: [dns:rr()],
    BestMatchRecords :: [dns:rr()],
    CnameRecords :: [dns:rr()]
) ->
    dns:message().
resolve_best_match_referral(
    Message, Zone, QLabels, QType, CnameChain, BestMatchRecords, ReferralRecords
) ->
    Authority = lists:filter(fun erldns_records:is_soa/1, BestMatchRecords),
    case {QType, Authority, CnameChain} of
        {_, [], []} ->
            % We are authoritative for the name since there was an SOA record
            % in the best match results.
            resolve_ent(Message, Zone, QLabels);
        {_, _, []} ->
            % Indicate that we are not authoritative for the name
            % as there were no SOA records in the best-match results.
            % The name has thus been delegated to another authority.
            Message#dns_message{
                aa = false, authority = Message#dns_message.authority ++ ReferralRecords
            };
        {?DNS_TYPE_ANY, _, _} ->
            % We are authoritative and the QType is ANY, return the original message
            Message;
        _ ->
            % We are authoritative and the QType is something other than ANY,
            % set the authority in the response
            Message#dns_message{authority = Authority}
    end.

-spec resolve_ent(Msg, Zone, QLabels) -> Msg when
    Msg :: dns:message(),
    Zone :: erldns:zone(),
    QLabels :: dns:labels().
resolve_ent(Message, Zone, QLabels) ->
    case erldns_zone_cache:is_record_name_in_zone_strict(Zone, QLabels) of
        false ->
            % No host name with the given record in the zone, return NXDOMAIN and include authority
            Message#dns_message{
                aa = true,
                rc = ?DNS_RCODE_NXDOMAIN,
                authority = Zone#zone.authority
            };
        true ->
            % Domain name exists in the zone, return NOERROR and include authority
            Message#dns_message{
                aa = true,
                rc = ?DNS_RCODE_NOERROR,
                authority = Zone#zone.authority
            }
    end.

%% Utility functions

%% If root hints are enabled, return an updated message with the root hints.
-spec optionally_add_root_hints(dns:message()) -> dns:message().
optionally_add_root_hints(Message) ->
    case erldns_config:use_root_hints() of
        true ->
            {Authority, Additional} = erldns_records:root_hints(),
            Message#dns_message{
                authority = Authority, additional = Message#dns_message.additional ++ Additional
            };
        _ ->
            Message
    end.

%% See if additional processing is necessary.
additional_processing(#dns_message{answers = Answers, authority = Authority} = Message, Zone) ->
    RequiresAdditionalProcessing = requires_additional_processing(Answers, Authority, []),
    additional_processing(Message, Zone, RequiresAdditionalProcessing).

%% No records require additional processing.
additional_processing(Message, _Zone, []) ->
    Message;
%% There are records with names that require additional processing.
additional_processing(Message, Zone, Names) ->
    RRs = lists:flatmap(fun(Name) -> records_under_apex(Zone, Name) end, Names),
    Records = lists:filter(erldns_records:match_types([?DNS_TYPE_A, ?DNS_TYPE_AAAA]), RRs),
    additional_processing(Message, Zone, Names, Records).

%% No additional A records were found, so just return the message.
additional_processing(Message, _Zone, _Names, []) ->
    Message;
%% Additional A records were found, so we add them to the additional section.
additional_processing(Message, _Zone, _Names, Records) ->
    Message#dns_message{additional = Message#dns_message.additional ++ Records}.

%% The records at a name at or below the zone's apex, from whichever zone in the cache holds it, as
%% for a query: this one, or one hosted below it. Nothing for a name outside the apex: a resolver
%% drops it as out of bailiwick (RFC 5452 §6), and the zone that holds it need not be in the same
%% hands as this one.
-spec records_under_apex(erldns:zone(), dns:dname()) -> [dns:rr()].
records_under_apex(#zone{labels = ZoneLabels}, Name) ->
    Labels = dns_domain:split(Name),
    case lists:suffix(ZoneLabels, Labels) of
        true -> erldns_zone_cache:get_records_by_name(Labels);
        false -> []
    end.

%% Given a list of answers find the names that require additional processing.
-spec requires_additional_processing([dns:rr()], [dns:rr()], [dns:dname()]) -> [dns:dname()].
requires_additional_processing([], [], Acc) ->
    Acc;
requires_additional_processing([#dns_rr{data = #dns_rrdata_ns{dname = Dname}} | Rest], More, Acc) ->
    requires_additional_processing(Rest, More, [Dname | Acc]);
requires_additional_processing(
    [#dns_rr{data = #dns_rrdata_mx{exchange = Exchange}} | Rest], More, Acc
) ->
    requires_additional_processing(Rest, More, [Exchange | Acc]);
requires_additional_processing([_ | Rest], More, Acc) ->
    requires_additional_processing(Rest, More, Acc);
requires_additional_processing([], More, Acc) ->
    requires_additional_processing(More, [], Acc).

complete_response(Msg) ->
    Msg1 = Msg#dns_message{
        qr = true,
        ad = false,
        cd = false
    },
    erldns_records:rewrite_soa_ttl(Msg1).
