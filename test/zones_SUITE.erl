-module(zones_SUITE).
-compile([export_all, nowarn_export_all]).

-behaviour(ct_suite).

-include_lib("stdlib/include/assert.hrl").
-include_lib("dns_erlang/include/dns.hrl").
-include_lib("erldns/include/erldns.hrl").
-include_lib("public_key/include/public_key.hrl").

-define(SAMPLE_PIPELINE, [erldns_zone_context, erldns_zone_standard, sample_custom_zone_pipe]).

-spec all() -> [ct_suite:ct_test_def()].
all() ->
    [
        {group, loader},
        {group, codec},
        {group, codec_sequential},
        {group, cache}
    ].

-spec groups() -> [ct_suite:ct_group_def()].
groups() ->
    [
        {loader, [parallel], [
            defaults,
            bad_config,
            strict_true,
            strict_false,
            strict_passes,
            one_bad_zone,
            bad_json,
            bad_json_not_list,
            valid_zones,
            load_dnssec_zone,
            wildcard_loose,
            load_zonefile,
            worker_do_load_file_zonefile,
            worker_do_load_file_json,
            load_zonefile_binary,
            load_zonefile_format_auto,
            load_zonefile_rfc3597,
            load_zonefile_with_custom_decoder,
            load_zonefile_drops_duplicate_records,
            load_zonefile_with_dnssec,
            empty_directory,
            zonefile_format_directory,
            auto_format_directory,
            error_handling_strict,
            error_handling_non_strict,
            multiple_errors,
            queued_requests,
            getter_coverage
        ]},
        {codec, [parallel], [
            json_to_erlang,
            json_to_erlang_txt_spf_records,
            json_to_erlang_ensure_sorting_and_defaults,
            json_record_to_erlang,
            json_record_soa_to_erlang,
            json_record_ns_to_erlang,
            json_record_a_to_erlang,
            json_record_aaaa_to_erlang,
            json_record_cds_to_erlang,
            json_record_tlsa_to_erlang,
            json_record_svcb_to_erlang,
            json_record_https_to_erlang,
            json_record_openpgpkey_to_erlang,
            json_record_smimea_to_erlang,
            json_record_uri_to_erlang,
            json_record_wallet_to_erlang,
            json_record_eui48_to_erlang,
            json_record_eui64_to_erlang,
            json_record_csync_to_erlang,
            json_record_dsync_to_erlang,
            json_record_zonemd_to_erlang,
            json_record_svcb_mandatory_valid,
            json_record_svcb_mandatory_self_reference,
            json_record_svcb_mandatory_missing_keys,
            json_record_https_mandatory_valid,
            json_record_svcb_no_mandatory,
            json_record_svcb_unknown_param,
            json_record_svcb_ech_param,
            json_record_svcb_ipv4hint_binary,
            json_record_svcb_ipv6hint_binary,
            json_record_svcb_no_default_alpn_without_alpn,
            json_record_svcb_ipv4hint_invalid,
            json_record_svcb_ipv6hint_invalid,
            json_record_svcb_keynnnn_format,
            json_record_null_data,
            json_record_unsupported_type,
            json_record_numeric_type,
            json_record_unknown_type_reaches_custom_decoders,
            json_record_without_type_name_reaches_custom_decoders,
            zone_pipeline_rejects_bad_pipes,
            zone_pipeline_leaves_out_disabled_pipes,
            zone_pipeline_checks_deps,
            zone_pipeline_pipe_returns,
            zone_record_pipes_run_first,
            decode_records_of_a_partial_zone,
            encode_meta_to_json,
            encode_record_names_end_with_one_dot,
            encode_decode_svcb,
            encode_decode_https,
            encode_decode_openpgpkey,
            encode_decode_smimea,
            encode_decode_uri,
            encode_decode_wallet,
            encode_decode_eui48,
            encode_decode_eui64,
            encode_decode_csync,
            encode_decode_dsync,
            encode_decode_zonemd,
            parse_json_keys_unsorted_proplists_time_unit,
            parse_json_keys_unsorted_proplists,
            rsa_keys_sign_as_before,
            parse_keysets_names_missing_keys,
            keys_stay_out_of_parse_errors,
            mldsa44_keys
        ]},
        {codec_sequential, [], [
            custom_decode,
            encode_meta_to_json_dnssec,
            json_record_context_filtered,
            zone_context_filters_json_records,
            zone_pipeline_kept_by_worker,
            zone_pipeline_without_worker,
            context_options_read_when_worker_starts,
            zone_pipeline_opts,
            zone_pipeline_from_config,
            zone_pipeline_bad_config,
            zone_pipes_see_zone_file_records,
            zone_pipe_encodes_its_records,
            zone_pipes_see_the_callers_opts,
            zone_pipes_hand_back_their_opts
        ]},
        {cache, [], [
            cache_coverage,
            lookup_zone,
            get_zone_records,
            get_records_by_name,
            get_records_by_name_and_type,
            get_records_by_name_ent,
            get_records_by_name_wildcard,
            get_records_by_name_wildcard_strict,
            get_authoritative_zone,
            get_delegations,
            is_in_any_zone,
            is_name_in_zone,
            is_record_name_in_zone,
            is_record_name_in_zone_strict,
            zone_name_existence,
            ent_blocks_wildcard_rfc4592,
            get_records_by_name_resolved,
            get_records_by_name_and_type_resolved,
            wildcard_deep_path_parent_record_labels,
            ent_blocks_wildcard_deep_path,
            exact_parent_blocks_wildcard_rfc4592,
            put_zone,
            put_zone_rrset,
            put_zone_rrset_fetch_soa_match,
            put_zone_rrset_records_count_with_existing_rrset,
            put_zone_rrset_records_count_with_new_rrset,
            put_zone_rrset_records_count_matches_cache,
            put_zone_rrset_records_count_with_dnssec_zone_and_new_rrset,
            put_zone_rrset_after_soa_delete,
            delete_zone_rrset_records_count_width_existing_rrset,
            delete_zone_rrset_records_count_width_dnssec_zone_and_existing_rrset,
            delete_zone_rrset_records_count_matches_cache,
            delete_zone_rrset_records_count_underflow,
            delete_zone_rrset_records_zone_not_found,
            rrset_sync_counter_dname_and_trailing_dot_same_key,
            delete_zone_cleans_sync_counters,
            delete_zone_keeps_other_zones_sync_counters,
            put_zone_keeps_sync_counters,
            rrset_changes_keep_zone_opts,
            put_rrset_sync_counter_lowers_it,
            put_rrset_sync_counter_same_key_however_spelled,
            put_zone_never_hides_names_it_keeps,
            generations_rise_per_zone_and_spread_zones,
            staged_zone_goes_live_on_commit,
            discard_zone_spares_a_published_zone,
            replaced_zone_outlives_a_late_settle,
            staged_zone_is_dropped_with_its_owner,
            staged_zone_outlives_a_hand_off_while_its_owner_lives,
            staging_that_fails_leaves_nothing_behind,
            replaced_zone_is_dropped_after_the_grace_period,
            dropped_generations_are_reported,
            drop_event_is_emitted_one_time,
            drop_event_is_emitted_one_time_after_a_write,
            drop_event_outlives_an_early_settle,
            put_zone_rrsets_writes_them_at_once,
            put_zone_rrsets_signs_after_delegation_removal,
            put_zone_rrsets_leaves_glue_unsigned,
            put_zone_rrsets_replaces_one_rrset_with_another,
            put_zone_rrsets_failure_changes_nothing,
            put_zone_rrsets_failure_of_one_rrset_changes_nothing,
            out_of_zone_records_are_ignored,
            out_of_zone_records_are_left_unsigned,
            out_of_zone_rrsets_are_ignored,
            lookups_match_the_select_reference,
            %% This test is the last one: a failure stops the cache, and the zones are lost
            header_without_labels_spares_the_cache
        ]}
    ].

-spec init_per_suite(ct_suite:ct_config()) -> ct_suite:ct_config().
init_per_suite(Config) ->
    application:unset_env(erldns, zones),
    Config.

-spec end_per_suite(ct_suite:ct_config()) -> term().
end_per_suite(_) ->
    application:unset_env(erldns, zones).

-spec init_per_group(ct_suite:ct_groupname(), ct_suite:ct_config()) -> ct_suite:ct_config().
init_per_group(loader, Config) ->
    [init_supervision_tree(Config, loader) | Config];
init_per_group(cache, Config) ->
    [init_supervision_tree(Config, cache) | Config];
init_per_group(codec, Config) ->
    [init_supervision_tree(Config, codec) | Config];
init_per_group(_, Config) ->
    Config.

-spec end_per_group(ct_suite:ct_groupname(), ct_suite:ct_config()) -> term().
end_per_group(cache, Config) ->
    application:unset_env(erldns, zones),
    Pid = proplists:get_value(cache, Config),
    ct:pal("Cache process is alive: ~p~n", [erlang:is_process_alive(Pid)]),
    exit(Pid, stop);
end_per_group(loader, Config) ->
    application:unset_env(erldns, zones),
    Pid = proplists:get_value(loader, Config),
    ct:pal("Cache process is alive: ~p~n", [erlang:is_process_alive(Pid)]),
    exit(Pid, stop);
end_per_group(codec, Config) ->
    application:unset_env(erldns, zones),
    Pid = proplists:get_value(codec, Config),
    ct:pal("Codec process is alive: ~p~n", [erlang:is_process_alive(Pid)]),
    exit(Pid, stop);
end_per_group(_, _Config) ->
    application:unset_env(erldns, zones).

-spec init_per_testcase(ct_suite:ct_testcase(), ct_suite:ct_config()) ->
    ct_suite:ct_config() | {skip, string()}.
init_per_testcase(mldsa44_keys, Config) ->
    case lists:member(mldsa44, crypto:supports(public_keys)) of
        true -> Config;
        false -> {skip, "crypto has no ML-DSA-44: OTP 28.1+ on OpenSSL 3.5+"}
    end;
init_per_testcase(_, Config) ->
    Config.

-spec end_per_testcase(ct_suite:ct_testcase(), ct_suite:ct_config()) -> term().
end_per_testcase(TestCase, _) ->
    _ = logger:remove_handler(TestCase),
    application:unset_env(erldns, zones).

%% Tests
custom_decode(_) ->
    start_pipeline_worker(#{pipeline => ?SAMPLE_PIPELINE}),
    Input = #{
        ~"name" => ~"example.com",
        ~"records" => [
            #{
                ~"name" => ~"example.com",
                ~"type" => ~"SAMPLE",
                ~"ttl" => 60,
                ~"data" => #{~"dname" => ~"example.net"},
                ~"context" => null
            }
        ]
    },
    Sample = #dns_rr{name = ~"example.com", type = 40000, ttl = 60, data = ~"example.net"},
    ?assertMatch(#zone{records = [Sample]}, erldns_zones:decode(Input)),
    stop_pipeline_worker().

encode_meta_to_json(_) ->
    ZoneName = unique_name(?FUNCTION_NAME),
    Z = erldns_zones:build_zone(ZoneName, ~"", [], []),
    erldns_zone_cache:put_zone(Z),
    Data = erldns_zones:encode(Z, #{mode => zone_meta_to_json}),
    JSON = iolist_to_binary(json:encode(Data)),
    ?assert(is_binary(JSON)),
    Decoded = json:decode(JSON),
    ?assertMatch(
        #{
            ~"erldns" := #{
                ~"zone" := #{
                    ~"name" := ZoneName,
                    ~"version" := _,
                    ~"records_count" := 0
                }
            }
        },
        Decoded
    ).

%% A record's name has one final dot, whether the zone gave it with one or without
encode_record_names_end_with_one_dot(_) ->
    ZoneName = ~"trailing-dot.example",
    Names = [
        ~"www.trailing-dot.example", ~"api.trailing-dot.example.", ~"a\\.b.trailing-dot.example"
    ],
    Records = [soa_rr(ZoneName) | [a_rr(Name, {192, 0, 2, 1}) || Name <- Names]],
    Z = erldns_zones:build_zone(ZoneName, ~"", Records, []),
    erldns_zone_cache:put_zone(Z),
    Encoded = erldns_zones:encode(cached(Z), #{mode => zone_records_to_json}),
    ?assertEqual(
        [
            ~"a\\.b.trailing-dot.example.",
            ~"api.trailing-dot.example.",
            ~"trailing-dot.example.",
            ~"www.trailing-dot.example."
        ],
        lists:sort([Name || #{~"name" := Name} <- Encoded])
    ).

encode_meta_to_json_dnssec(Config) ->
    DataDir = proplists:get_value(data_dir, Config),
    Path = filename:join(DataDir, "dnssec-zone.json"),
    application:set_env(erldns, zones, #{path => Path, pipeline => ?SAMPLE_PIPELINE}),
    {ok, _} = erldns_zones:start_link(),
    LoadConfig = #{path => Path},
    ?assertMatch(1, erldns_zone_loader:load_zones(LoadConfig)),
    ZoneName = ~"example-dnssec.com",
    RecordName = ~"example-dnssec.com",
    Records = erldns_zone_cache:get_zone_records(ZoneName),
    Z = erldns_zones:build_zone(ZoneName, ~"", Records, []),
    Data = erldns_zones:encode(cached(Z), #{mode => {zone_records_to_json, RecordName}}),
    JSON = iolist_to_binary(json:encode(Data)),
    ?assert(is_binary(JSON)),
    ?assertMatch(L when 8 =:= length(L), json:decode(JSON)).

json_to_erlang(_) ->
    R = erldns_zones:decode(json:decode(input())),
    ?assertMatch(#zone{}, R).

json_to_erlang_txt_spf_records(_) ->
    I =
        ~"""
    {
      "name": "example.com",
      "records": [
        {
          "context": [],
          "data": {
            "txts": ["this is a test"]
          },
          "name": "example.com",
          "ttl": 3600,
          "type": "TXT"
        }
      ],
      "sha": "10ea56ad7be9d3e6e75be3a15ef0dfabe9facafba486d74914e7baf8fb36638e"
    }
    """,
    Json = json:decode(I),
    R = erldns_zones:decode(Json),
    Expected = [
        #dns_rr{
            name = ~"example.com",
            type = 16,
            class = 1,
            ttl = 3600,
            data = #dns_rrdata_txt{txt = [~"this is a test"]}
        }
    ],
    ?assertMatch(
        #zone{
            name = ~"example.com",
            version = Sha,
            records = Expected,
            keysets = []
        } when is_binary(Sha),
        R
    ).

json_to_erlang_ensure_sorting_and_defaults(_) ->
    ?assertMatch(
        #zone{name = ~"foo.org", version = <<>>, records = [], keysets = []},
        erldns_zones:decode(#{~"name" => ~"foo.org", ~"records" => []})
    ).

json_record_to_erlang(_) ->
    ?assertEqual(not_implemented, erldns_zone_standard:json_record_to_erlang(#{})),
    Name = ~"example.com",
    Data = #{
        ~"name" => Name, ~"type" => ~"SOA", ~"ttl" => 3600, ~"data" => null, ~"context" => null
    },
    ?assertEqual(not_implemented, erldns_zone_standard:json_record_to_erlang(Data)).

json_record_soa_to_erlang(_) ->
    Name = ~"example.com",
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_SOA,
            data =
                #dns_rrdata_soa{
                    mname = ~"ns1.example.com",
                    rname = ~"admin.example.com",
                    serial = 12345,
                    refresh = 555,
                    retry = 666,
                    expire = 777,
                    minimum = 888
                },
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"SOA",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"mname" => ~"ns1.example.com",
                ~"rname" => ~"admin.example.com",
                ~"serial" => 12345,
                ~"refresh" => 555,
                ~"retry" => 666,
                ~"expire" => 777,
                ~"minimum" => 888
            },
            ~"context" => null
        })
    ).

json_record_ns_to_erlang(_) ->
    Name = ~"example.com",
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_NS,
            data = #dns_rrdata_ns{dname = ~"ns1.example.com"},
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"NS",
            ~"ttl" => 3600,
            ~"data" => #{~"dname" => ~"ns1.example.com"},
            ~"context" => null
        })
    ).

json_record_a_to_erlang(_) ->
    Name = ~"example.com",
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_A,
            data = #dns_rrdata_a{ip = {1, 2, 3, 4}},
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"A",
            ~"ttl" => 3600,
            ~"data" => #{~"ip" => ~"1.2.3.4"},
            ~"context" => null
        })
    ).

json_record_aaaa_to_erlang(_) ->
    Name = ~"example.com",
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_AAAA,
            data = #dns_rrdata_aaaa{ip = {0, 0, 0, 0, 0, 0, 0, 1}},
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"AAAA",
            ~"ttl" => 3600,
            ~"data" => #{~"ip" => ~"::1"},
            ~"context" => null
        })
    ).

json_record_cds_to_erlang(_) ->
    Name = ~"example-dnssec.com",
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_CDS,
            data =
                #dns_rrdata_cds{
                    keytag = 0,
                    digest_type = 2,
                    alg = 8,
                    digest = binary:decode_hex(
                        ~"4315A7AD09AE0BEBA6CC3104BBCD88000ED796887F1C4D520A3A608D715B72CA"
                    )
                },
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"CDS",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"keytag" => 0,
                ~"digest_type" => 2,
                ~"alg" => 8,
                ~"digest" =>
                    ~"4315A7AD09AE0BEBA6CC3104BBCD88000ED796887F1C4D520A3A608D715B72CA"
            },
            ~"context" => null
        })
    ).

json_record_tlsa_to_erlang(_) ->
    Name = ~"example-dnssec.com",
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_TLSA,
            data =
                #dns_rrdata_tlsa{
                    usage = 3,
                    selector = 1,
                    matching_type = 1,
                    certificate = binary:decode_hex(
                        ~"DE38C1C08EB239D76B45DA575C70151CE7DA13A935BF5FB887B4E43664D6F728"
                    )
                },
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"TLSA",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"usage" => 3,
                ~"selector" => 1,
                ~"matching_type" => 1,
                ~"certificate" =>
                    ~"DE38C1C08EB239D76B45DA575C70151CE7DA13A935BF5FB887B4E43664D6F728"
            },
            ~"context" => null
        })
    ).

parse_json_keys_unsorted_proplists_time_unit(_) ->
    Base = #{
        ~"ksk" => ksk_private_key(),
        ~"ksk_alg" => 8,
        ~"ksk_keytag" => 37440,
        ~"zsk" => zsk_private_key(),
        ~"zsk_alg" => 8,
        ~"zsk_keytag" => 49016
    },
    %% nanoseconds
    ?assertMatch(
        [#keyset{inception = 1749478020, valid_until = 1781014020}],
        erldns_zone_decoder:parse_keysets([
            Base#{
                ~"inception" => ~"2025-06-09T14:07:00.916361083Z",
                ~"until" => ~"2026-06-09T14:07:00.916361083Z"
            }
        ])
    ),
    %% microseconds
    ?assertMatch(
        [#keyset{inception = 1749478020, valid_until = 1781014020}],
        erldns_zone_decoder:parse_keysets([
            Base#{
                ~"inception" => ~"2025-06-09T14:07:00.916361Z",
                ~"until" => ~"2026-06-09T14:07:00.916361Z"
            }
        ])
    ),
    %% milliseconds
    ?assertMatch(
        [#keyset{inception = 1749478020, valid_until = 1781014020}],
        erldns_zone_decoder:parse_keysets([
            Base#{
                ~"inception" => ~"2025-06-09T14:07:00.916Z",
                ~"until" => ~"2026-06-09T14:07:00.916Z"
            }
        ])
    ),
    %% seconds
    ?assertMatch(
        [#keyset{inception = 1749478020, valid_until = 1781014020}],
        erldns_zone_decoder:parse_keysets([
            Base#{
                ~"inception" => ~"2025-06-09T14:07:00Z",
                ~"until" => ~"2026-06-09T14:07:00Z"
            }
        ])
    ).

parse_json_keys_unsorted_proplists(_) ->
    Bytes = fun binary:encode_unsigned/1,
    KskE = Bytes(1025),
    KskN = Bytes(
        117942195211355436516708579275854541924575773884167758398377054474457061084450782563901956510831117716183526402173215071572529228555976594387632086643427143744605045813923857147839015187463121492324352653506190767692034127161982651669657643423469824721891177589201529187860925827553628207715191151413138514807
    ),
    KskD = Bytes(
        105745246243156727959858716443424706369448913365414799968886354206854672328400262610952095642393948469436742208387497220268443279066285356333886719634448317208189715942402022382731037836531762881862458283240610274107136766709456566004076449761688996028612988763775001691587086168632010166111722279727494037097
    ),
    ZskE = Bytes(513),
    ZskN = Bytes(
        9170529505818457214552347052832728824507861128011245996056627438339703762731346681703094163316286362641501571794424157931806097889892946273849538579240359
    ),
    ZskD = Bytes(
        5130491166023191463112131781994138738077497356216817935415696052248528225933414267440640871636073852185344964288812312263453467652493907737029964715172561
    ),
    %% An RSA key is its exponent, modulus and private exponent, then the CRT's
    %% numbers, all as bytes
    ?assertMatch(
        [
            #keyset{
                key_signing_key = [KskE, KskN, KskD, _, _, _, _, _],
                key_signing_key_tag = 37440,
                key_signing_alg = 8,
                zone_signing_key = [ZskE, ZskN, ZskD, _, _, _, _, _],
                zone_signing_key_tag = 49016,
                zone_signing_alg = 8,
                inception = 1479123418,
                valid_until = 1486899418
            }
        ],
        erldns_zone_decoder:parse_keysets([
            #{
                ~"ksk" => ksk_private_key(),
                ~"ksk_alg" => 8,
                ~"ksk_keytag" => 37440,
                ~"zsk" => zsk_private_key(),
                ~"zsk_alg" => 8,
                ~"zsk_keytag" => 49016,
                ~"inception" => ~"2016-11-14T11:36:58.851612Z",
                ~"until" => ~"2017-02-12T11:36:58.849384Z"
            }
        ])
    ).

%% RSA PKCS #1 v1.5 signatures are deterministic, so a key with the CRT's numbers,
%% as bytes, signs to the same bytes as its exponent, modulus and private exponent
%% as integers, as parse_keysets/1 gave them before
rsa_keys_sign_as_before(_) ->
    [#keyset{key_signing_key = Ksk, zone_signing_key = Zsk}] =
        erldns_zone_decoder:parse_keysets([
            #{
                ~"ksk" => ksk_private_key(),
                ~"ksk_alg" => 8,
                ~"ksk_keytag" => 37440,
                ~"zsk" => zsk_private_key(),
                ~"zsk_alg" => 8,
                ~"zsk_keytag" => 49016,
                ~"inception" => ~"2016-11-14T11:36:58Z",
                ~"until" => ~"2017-02-12T11:36:58Z"
            }
        ]),
    RR = #dns_rr{
        name = ~"www.example.com",
        type = ?DNS_TYPE_A,
        ttl = 3600,
        data = #dns_rrdata_a{ip = {192, 0, 2, 1}}
    },
    Opts = #{inception => 1479123418, expiration => 1486899418},
    [
        begin
            ?assert(lists:all(fun is_binary/1, Key)),
            %% In the order crypto takes them: E1 = D mod (P1 - 1),
            %% E2 = D mod (P2 - 1) and C = 1 / P2 mod P1. In another order, OpenSSL
            %% still signs the same, without the CRT and so more slowly
            [_, _, KeyD, P1, P2, E1, E2, C] = [binary:decode_unsigned(B) || B <- Key],
            ?assertEqual(E1, KeyD rem (P1 - 1)),
            ?assertEqual(E2, KeyD rem (P2 - 1)),
            ?assertEqual(1, C * P2 rem P1),
            #'RSAPrivateKey'{publicExponent = E, modulus = N, privateExponent = D} =
                public_key:pem_entry_decode(hd(public_key:pem_decode(Pem))),
            WithoutCrt = [binary:encode_unsigned(Number) || Number <- [E, N, D]],
            ?assertEqual(
                dns_sec:sign_rr([RR], ~"example.com", 1, 8, WithoutCrt, Opts),
                dns_sec:sign_rr([RR], ~"example.com", 1, 8, Key, Opts)
            )
        end
     || {Key, Pem} <- [{Ksk, ksk_private_key()}, {Zsk, zsk_private_key()}]
    ].

%% The error names the missing keys, and neither it nor its stacktrace holds the private keys
parse_keysets_names_missing_keys(_) ->
    Incomplete = #{~"ksk" => ksk_private_key(), ~"ksk_alg" => 8, ~"zsk" => zsk_private_key()},
    Missing = [~"ksk_keytag", ~"zsk_keytag", ~"zsk_alg", ~"inception", ~"until"],
    Secrets = [ksk_private_key(), zsk_private_key()],
    Parse = fun() -> erldns_zone_decoder:parse_keysets([Incomplete]) end,
    ?assertEqual({invalid_keyset, Missing}, raised_without(Secrets, Parse)),
    ?assertError(invalid_keyset, erldns_zone_decoder:parse_keysets([ksk_private_key()])).

%% A key or zone that can't be used fails without the private keys in the error or its stacktrace
keys_stay_out_of_parse_errors(_) ->
    P521 = public_key:generate_key({namedCurve, secp521r1}),
    #'ECPrivateKey'{privateKey = P521Bytes} = P521,
    P521Entry = public_key:pem_entry_encode('ECPrivateKey', P521),
    P521Pem = public_key:pem_encode([P521Entry]),
    Keyset = #{
        ~"ksk" => P521Pem,
        ~"ksk_alg" => 8,
        ~"ksk_keytag" => 1,
        ~"zsk" => zsk_private_key(),
        ~"zsk_alg" => 8,
        ~"zsk_keytag" => 2,
        ~"inception" => ~"2016-11-14T11:36:58Z",
        ~"until" => ~"2017-02-12T11:36:58Z"
    },
    Secrets = [P521Pem, P521Bytes, zsk_private_key()],
    %% A key type erldns doesn't sign with
    Unsupported = fun() -> erldns_zone_decoder:parse_keysets([Keyset]) end,
    ?assertMatch(
        {unsupported_key, {'ECPrivateKey', {namedCurve, _}}}, raised_without(Secrets, Unsupported)
    ),
    %% A key that doesn't parse
    Garbage = ~"-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n",
    Invalid = fun() -> erldns_zone_decoder:parse_keysets([Keyset#{~"ksk" := Garbage}]) end,
    ?assertEqual(invalid_key, raised_without(Secrets, Invalid)),
    %% Keys given as one keyset instead of a list of them
    NotAList = fun() -> erldns_zone_decoder:parse_keysets(Keyset) end,
    ?assertEqual(invalid_keysets, raised_without(Secrets, NotAList)),
    %% A zone without records
    Zone = #{~"name" => ~"example.com", ~"keys" => [Keyset]},
    ?assertMatch(
        {invalid_zone, [_, _]}, raised_without(Secrets, fun() -> erldns_zones:decode(Zone) end)
    ),
    ?assertError(invalid_zone, erldns_zones:decode(not_a_zone)).

%% An ML-DSA-44 key loads as its expanded key, or as its seed where the PEM holds only that;
%% another ML-DSA parameter set fails without the key in the error or its stacktrace.
%% The keys are plain tuples, because OTP 28.0 has no 'ML-DSAPrivateKey' record
mldsa44_keys(_) ->
    Seed = binary:copy(<<16#5A>>, 32),
    ExpandedKey = binary:copy(<<16#A5>>, 2560),
    Pem = fun(Key) ->
        Entry = public_key:pem_entry_encode('PrivateKeyInfo', Key),
        public_key:pem_encode([Entry])
    end,
    SeedOnly = Pem({'ML-DSAPrivateKey', mldsa44, Seed, ~""}),
    Both = Pem({'ML-DSAPrivateKey', mldsa44, Seed, ExpandedKey}),
    Keyset = #{
        ~"ksk" => SeedOnly,
        ~"ksk_alg" => 18,
        ~"ksk_keytag" => 1,
        ~"zsk" => Both,
        ~"zsk_alg" => 18,
        ~"zsk_keytag" => 2,
        ~"inception" => ~"2026-11-16T00:00:00Z",
        ~"until" => ~"2046-11-16T00:00:00Z"
    },
    ?assertMatch(
        [#keyset{key_signing_key = Seed, zone_signing_key = ExpandedKey}],
        erldns_zone_decoder:parse_keysets([Keyset])
    ),
    MlDsa65 = Pem({'ML-DSAPrivateKey', mldsa65, Seed, ~""}),
    Unsupported = fun() -> erldns_zone_decoder:parse_keysets([Keyset#{~"ksk" := MlDsa65}]) end,
    ?assertEqual(
        {unsupported_key, {'ML-DSAPrivateKey', mldsa65}},
        raised_without([MlDsa65, Seed, Both, ExpandedKey], Unsupported)
    ).

json_record_svcb_to_erlang(_) ->
    Name = ~"example.com",
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_SVCB,
            data =
                #dns_rrdata_svcb{
                    svc_priority = 0,
                    target_name = ~"target.example.com",
                    svc_params = #{?DNS_SVCB_PARAM_PORT => 8080}
                },
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"SVCB",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"svc_priority" => 0,
                ~"target_name" => ~"target.example.com",
                ~"svc_params" => #{~"port" => 8080}
            },
            ~"context" => null
        })
    ).

json_record_https_to_erlang(_) ->
    Name = ~"example.com",
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_HTTPS,
            data =
                #dns_rrdata_https{
                    svc_priority = 1,
                    target_name = ~".",
                    svc_params = #{
                        ?DNS_SVCB_PARAM_ALPN => [~"h2", ~"h3"],
                        ?DNS_SVCB_PARAM_NO_DEFAULT_ALPN => none
                    }
                },
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"HTTPS",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"svc_priority" => 1,
                ~"target_name" => ~".",
                ~"svc_params" => #{
                    ~"alpn" => [~"h2", ~"h3"],
                    ~"no-default-alpn" => null
                }
            },
            ~"context" => null
        })
    ).

json_record_svcb_mandatory_valid(_) ->
    Name = ~"example.com",
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_SVCB,
            data =
                #dns_rrdata_svcb{
                    svc_priority = 1,
                    target_name = ~"target.example.com",
                    svc_params = #{
                        ?DNS_SVCB_PARAM_MANDATORY => [?DNS_SVCB_PARAM_PORT, ?DNS_SVCB_PARAM_ALPN],
                        ?DNS_SVCB_PARAM_PORT => 8080,
                        ?DNS_SVCB_PARAM_ALPN => [~"h2"]
                    }
                },
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"SVCB",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"svc_priority" => 1,
                ~"target_name" => ~"target.example.com",
                ~"svc_params" => #{
                    ~"mandatory" => [~"port", ~"alpn"],
                    ~"port" => 8080,
                    ~"alpn" => [~"h2"]
                }
            }
        })
    ).

json_record_svcb_mandatory_self_reference(_) ->
    Name = ~"example.com",
    ?assertException(
        error,
        {svcb_mandatory_validation_error, {mandatory_self_reference, ?DNS_SVCB_PARAM_MANDATORY}},
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"SVCB",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"svc_priority" => 1,
                ~"target_name" => ~"target.example.com",
                ~"svc_params" => #{
                    ~"mandatory" => [~"mandatory", ~"port"]
                }
            }
        })
    ).

json_record_svcb_mandatory_missing_keys(_) ->
    Name = ~"example.com",
    ?assertException(
        error,
        {svcb_mandatory_validation_error, {missing_mandatory_keys, [?DNS_SVCB_PARAM_PORT]}},
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"SVCB",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"svc_priority" => 1,
                ~"target_name" => ~"target.example.com",
                ~"svc_params" => #{
                    ~"mandatory" => [~"port", ~"alpn"],
                    ~"alpn" => [~"h2"]
                    %% Missing port parameter
                }
            }
        })
    ).

json_record_https_mandatory_valid(_) ->
    Name = ~"example.com",
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_HTTPS,
            data =
                #dns_rrdata_https{
                    svc_priority = 1,
                    target_name = ~"target.example.com",
                    svc_params = #{
                        ?DNS_SVCB_PARAM_MANDATORY => [?DNS_SVCB_PARAM_IPV4HINT],
                        ?DNS_SVCB_PARAM_IPV4HINT => [{192, 0, 2, 1}]
                    }
                },
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"HTTPS",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"svc_priority" => 1,
                ~"target_name" => ~"target.example.com",
                ~"svc_params" => #{
                    ~"mandatory" => [~"ipv4hint"],
                    ~"ipv4hint" => [~"192.0.2.1"]
                }
            }
        })
    ).

json_record_svcb_no_mandatory(_) ->
    Name = ~"example.com",
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_SVCB,
            data =
                #dns_rrdata_svcb{
                    svc_priority = 1,
                    target_name = ~"target.example.com",
                    svc_params = #{
                        ?DNS_SVCB_PARAM_PORT => 443,
                        ?DNS_SVCB_PARAM_IPV6HINT => [{16#2001, 16#db8, 0, 0, 0, 0, 0, 1}]
                    }
                },
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"SVCB",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"svc_priority" => 1,
                ~"target_name" => ~"target.example.com",
                ~"svc_params" => #{
                    ~"port" => 443,
                    ~"ipv6hint" => [~"2001:db8::1"]
                }
            }
        })
    ).

json_record_svcb_unknown_param(_) ->
    Name = ~"example.com",
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_SVCB,
            data =
                #dns_rrdata_svcb{
                    svc_priority = 1,
                    target_name = ~"target.example.com",
                    svc_params = #{
                        ?DNS_SVCB_PARAM_PORT => 8080
                    }
                },
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"SVCB",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"svc_priority" => 1,
                ~"target_name" => ~"target.example.com",
                ~"svc_params" => #{
                    ~"port" => 8080,
                    ~"unknown_param" => ~"should_be_ignored",
                    ~"another_unknown" => 123
                }
            }
        })
    ).

json_record_svcb_ech_param(_) ->
    Name = ~"example.com",
    ECHData = <<1, 2, 3, 4, 5>>,
    %% JSON carries the ECHConfigList in base64; the record holds the raw octets
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_SVCB,
            data =
                #dns_rrdata_svcb{
                    svc_priority = 1,
                    target_name = ~"target.example.com",
                    svc_params = #{
                        ?DNS_SVCB_PARAM_ECH => ECHData
                    }
                },
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"SVCB",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"svc_priority" => 1,
                ~"target_name" => ~"target.example.com",
                ~"svc_params" => #{
                    ~"ech" => base64:encode(ECHData)
                }
            }
        })
    ).

json_record_svcb_ipv4hint_binary(_) ->
    Name = ~"example.com",
    %% Test IPv4 hint with binary IP addresses (should convert to list)
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_SVCB,
            data =
                #dns_rrdata_svcb{
                    svc_priority = 1,
                    target_name = ~"target.example.com",
                    svc_params = #{
                        ?DNS_SVCB_PARAM_IPV4HINT => [{192, 0, 2, 1}, {192, 0, 2, 2}]
                    }
                },
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"SVCB",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"svc_priority" => 1,
                ~"target_name" => ~"target.example.com",
                ~"svc_params" => #{
                    ~"ipv4hint" => [<<"192.0.2.1">>, <<"192.0.2.2">>]
                }
            }
        })
    ).

json_record_svcb_ipv6hint_binary(_) ->
    Name = ~"example.com",
    %% Test IPv6 hint with binary IP addresses (should convert to list)
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_SVCB,
            data =
                #dns_rrdata_svcb{
                    svc_priority = 1,
                    target_name = ~"target.example.com",
                    svc_params = #{
                        ?DNS_SVCB_PARAM_IPV6HINT => [{16#2001, 16#db8, 0, 0, 0, 0, 0, 1}]
                    }
                },
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"SVCB",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"svc_priority" => 1,
                ~"target_name" => ~"target.example.com",
                ~"svc_params" => #{
                    ~"ipv6hint" => [<<"2001:db8::1">>]
                }
            }
        })
    ).

json_record_svcb_no_default_alpn_without_alpn(_) ->
    Name = ~"example.com",
    %% RFC 9460 §7.1.1
    ?assertException(
        error,
        {svcb_mandatory_validation_error, {no_default_alpn_without_alpn, _}},
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"SVCB",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"svc_priority" => 1,
                ~"target_name" => ~"target.example.com",
                ~"svc_params" => #{
                    ~"no-default-alpn" => null
                }
            }
        })
    ).

json_record_svcb_ipv4hint_invalid(_) ->
    Name = ~"example.com",
    %% Test that invalid IPv4 addresses raises an error
    ?assertException(
        error,
        {invalid_ipv4_in_json, _, _},
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"SVCB",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"svc_priority" => 1,
                ~"target_name" => ~"target.example.com",
                ~"svc_params" => #{
                    ~"ipv4hint" => [~"invalid.ip.address"]
                }
            }
        })
    ).

json_record_svcb_ipv6hint_invalid(_) ->
    Name = ~"example.com",
    %% Test that invalid IPv6 addresses raises an error
    ?assertException(
        error,
        {invalid_ipv6_in_json, _, _},
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"SVCB",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"svc_priority" => 1,
                ~"target_name" => ~"target.example.com",
                ~"svc_params" => #{
                    ~"ipv6hint" => [~"invalid::ipv6::address"]
                }
            }
        })
    ).

json_record_svcb_keynnnn_format(_) ->
    Name = ~"example.com",
    %% Test that keyNNNN format is supported (dns_erlang supports this)
    %% Test with various keyNNNN formats: key997, key0998, key999
    Key997Value = <<"quoted">>,
    Key998Value = <<"foo">>,
    Key999Value = <<"bar">>,
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_SVCB,
            data =
                #dns_rrdata_svcb{
                    svc_priority = 6,
                    target_name = ~".",
                    svc_params = #{
                        997 => Key997Value,
                        998 => Key998Value,
                        999 => Key999Value
                    }
                },
            ttl = 120
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"SVCB",
            ~"ttl" => 120,
            ~"data" => #{
                ~"svc_priority" => 6,
                ~"target_name" => ~".",
                ~"svc_params" => #{
                    ~"key997" => Key997Value,
                    ~"key0998" => Key998Value,
                    ~"key999" => Key999Value
                }
            }
        })
    ),
    %% Test that keyNNNN format works in mandatory parameter list
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_SVCB,
            data =
                #dns_rrdata_svcb{
                    svc_priority = 1,
                    target_name = ~"target.example.com",
                    svc_params = #{
                        ?DNS_SVCB_PARAM_MANDATORY => [997, 998],
                        997 => Key997Value,
                        998 => Key998Value
                    }
                },
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"SVCB",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"svc_priority" => 1,
                ~"target_name" => ~"target.example.com",
                ~"svc_params" => #{
                    ~"mandatory" => [~"key997", ~"key0998"],
                    ~"key997" => Key997Value,
                    ~"key0998" => Key998Value
                }
            }
        })
    ).

json_record_null_data(_) ->
    %% Test that records with null data return not_implemented
    ?assertEqual(
        not_implemented,
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => ~"example.com",
            ~"type" => ~"A",
            ~"ttl" => 3600,
            ~"data" => null
        })
    ).

json_record_unsupported_type(_) ->
    %% Test that unsupported record types are dropped
    Unsupported = #{
        ~"name" => ~"example.com",
        ~"type" => ~"UNKNOWN_TYPE",
        ~"ttl" => 3600,
        ~"data" => #{}
    },
    ?assertEqual([], decode_records([Unsupported])).

json_record_numeric_type(_) ->
    %% A bare numeric type name is a standard record, not a custom one, and must still be
    %% decoded rather than handed to the custom decoders.
    Numeric = #{
        ~"name" => ~"example.com",
        ~"type" => integer_to_binary(?DNS_TYPE_A),
        ~"ttl" => 3600,
        ~"data" => #{~"ip" => ~"192.0.2.1"}
    },
    ?assertEqual(
        [
            #dns_rr{
                name = ~"example.com",
                type = ?DNS_TYPE_A,
                data = #dns_rrdata_a{ip = {192, 0, 2, 1}},
                ttl = 3600
            }
        ],
        decode_records([Numeric])
    ).

json_record_unknown_type_reaches_custom_decoders(_) ->
    %% A type name dns_erlang does not know belongs to a custom decoder. erldns_zone_standard
    %% leaves it as JSON for the pipes after it, without dns_json raising on the way, which
    %% is what makes a zone of such records decode in the same time as a zone of standard ones.
    %% A pipe that doesn't decode it leaves it as JSON too.
    %% `TYPE65535' is here because it looks decodable and is not: `dns_names:name_type/1'
    %% has no clause for RFC 3597's generic spelling and `string:to_integer/1' does not
    %% strip the prefix, so dns_json rejects it too and it belongs to the custom decoders.
    lists:foreach(
        fun(Type) ->
            Json = #{~"name" => ~"example.com", ~"type" => Type, ~"ttl" => 3600, ~"data" => #{}},
            Pipes = [erldns_zone_standard, sample_custom_zone_pipe],
            ?assertMatch([Json], run_pipes(Pipes, [Json]))
        end,
        [~"CUSTOM", ~"TYPE65535"]
    ).

json_record_without_type_name_reaches_custom_decoders(_) ->
    %% `dns_json:from_map/1' guards its record clause on a binary type, so a record without
    %% one is not a standard record by construction: missing, empty and non-binary alike
    %% belong to the custom decoders, and are dropped when there are none.
    Untyped = #{~"name" => ~"example.com", ~"ttl" => 3600, ~"data" => #{}},
    lists:foreach(
        fun(JsonRecord) ->
            ?assertMatch([JsonRecord], run_pipes([erldns_zone_standard], [JsonRecord])),
            ?assertEqual([], decode_records([JsonRecord]))
        end,
        [Untyped, Untyped#{~"type" => ~""}, Untyped#{~"type" => ?DNS_TYPE_A}]
    ).

json_record_context_filtered(_) ->
    %% Test that records are filtered by context options
    application:set_env(erldns, zones, #{
        context_options => #{
            match_empty => false,
            allow => [~"production"]
        }
    }),
    Pipes = [erldns_zone_context, erldns_zone_standard],
    Json = json_a(~"example.com"),
    %% Record with empty context should be filtered out
    ?assertMatch([], run_pipes(Pipes, [Json#{~"context" => []}])),
    %% Record with matching context should pass
    ?assertMatch(
        [
            #dns_rr{
                name = ~"example.com",
                type = ?DNS_TYPE_A,
                data = #dns_rrdata_a{ip = {192, 0, 2, 1}},
                ttl = 60
            }
        ],
        run_pipes(Pipes, [Json#{~"context" => [~"production"]}])
    ).

zone_pipeline_rejects_bad_pipes(_) ->
    NonMap = ?FUNCTION_NAME,
    meck:new(NonMap, [non_strict]),
    try
        meck:expect(NonMap, decode, fun(Entries, _) -> Entries end),
        meck:expect(NonMap, prepare, fun(_) -> not_a_map end),
        ?assertError({badpipe, {module, nofile}}, run_pipes([this_module_does_not_exist])),
        ?assertError({badpipe, {module_does_not_export_decode, ?MODULE}}, run_pipes([?MODULE])),
        ?assertError({badpipe, {function_pipe_has_wrong_arity, _}}, run_pipes([fun(E) -> E end])),
        ?assertError({badpipe, {invalid_pipe, "a_pipe"}}, run_pipes(["a_pipe"])),
        ?assertError({badpipe, {module_init_returned_non_map, NonMap}}, run_pipes([NonMap]))
    after
        meck:unload(NonMap)
    end.

zone_pipeline_leaves_out_disabled_pipes(_) ->
    Disabled = ?FUNCTION_NAME,
    meck:new(Disabled, [non_strict]),
    try
        meck:expect(Disabled, decode, fun(Entries, _) -> Entries end),
        meck:expect(Disabled, encode, fun(_) -> not_implemented end),
        meck:expect(Disabled, prepare, fun(_) -> disabled end),
        ?assertMatch({[], [], [], _}, erldns_zone_pipeline:prepare([Disabled]))
    after
        meck:unload(Disabled)
    end.

zone_pipeline_checks_deps(_) ->
    ?assertError(
        {badpipe,
            {unsatisfied_dependency, #{
                pipe := erldns_zone_context, requires := erldns_zone_standard
            }}},
        run_pipes([erldns_zone_standard, erldns_zone_context])
    ),
    Standard = fun erldns_zone_standard:decode_record/3,
    ?assertMatch(
        {[Standard], [], [], _},
        erldns_zone_pipeline:prepare([erldns_zone_context, erldns_zone_standard])
    ).

zone_pipeline_pipe_returns(_) ->
    AddKey = fun(Entries, Opts) -> {[a | Entries], Opts#{key => value}} end,
    SeeKey = fun(Entries, #{key := value, scope := partial}) -> [b | Entries] end,
    Prepared = erldns_zone_pipeline:prepare([AddKey, SeeKey]),
    ?assertMatch(
        {[b, a], #{key := value}},
        erldns_zone_pipeline:run(
            [], #{zone_name => ~"", version => ~"", scope => partial}, Prepared
        )
    ),
    Reject = fun(_, _) -> {error, nope} end,
    ?assertError({zone_rejected, Reject, nope}, run_pipes([Reject])),
    Bad = fun(_, _) -> foo end,
    ?assertError({bad_zone_pipe_return, Bad, foo}, run_pipes([Bad])),
    Raise = fun(_, _) -> erlang:error(boom) end,
    ?assertError(boom, run_pipes([Raise])).

%% Every decode_record/3 runs before any decode/2, wherever they are in the pipeline, and gets the
%% record as it was given along with the record as the pipes before it left it. The options it
%% returns reach the pipes after it, the records after it, and every decode/2.
zone_record_pipes_run_first(_) ->
    Spy = spy(),
    Double = fun(_, #{~"n" := N} = Entry, _) -> Entry#{~"n" := 2 * N} end,
    %% Counts the records it gets, and drops those marked drop
    Count = fun
        (#{~"drop" := true}, _, Opts) -> {drop, Opts#{seen => maps:get(seen, Opts, 0) + 1}};
        (_, Entry, Opts) -> {Entry, Opts#{seen => maps:get(seen, Opts, 0) + 1}}
    end,
    %% Drops those marked skip, once Count has counted them
    Skip = fun
        (#{~"skip" := true}, _, _) -> drop;
        (_, Entry, _) -> Entry
    end,
    Given = fun(#{~"n" := N}, Entry, #{scope := zone, seen := SoFar}) ->
        Entry#{~"given" => N, ~"seen" => SoFar}
    end,
    Entries = [
        #{~"n" => 1}, #{~"n" => 2, ~"drop" => true}, #{~"n" => 3, ~"skip" => true}, #{~"n" => 4}
    ],
    Decoded = [
        #{~"n" => 2, ~"given" => 1, ~"seen" => 1}, #{~"n" => 8, ~"given" => 4, ~"seen" => 4}
    ],
    ?assertMatch(Decoded, run_pipes([Spy, Double, Count, Skip, Given], Entries)),
    {Spied, #{seen := Seen}} = spied(),
    ?assertEqual({Decoded, 4}, {Spied, Seen}),
    Reject = fun(_, _, _) -> {error, nope} end,
    ?assertError({zone_rejected, Reject, nope}, run_pipes([Reject], Entries)),
    %% A record pipe that returns no record fails the decode, as a codec's not_implemented would
    Bad = fun(_, _, _) -> not_implemented end,
    ?assertError({bad_zone_pipe_return, Bad, not_implemented}, run_pipes([Bad], Entries)),
    BadWithOpts = fun(_, _, Opts) -> {not_implemented, Opts} end,
    ?assertError(
        {bad_zone_pipe_return, BadWithOpts, {not_implemented, _}}, run_pipes([BadWithOpts], Entries)
    ),
    ?assertMatch({[Double], [Spy], [], _}, erldns_zone_pipeline:prepare([Spy, Double])).

decode_records_of_a_partial_zone(_) ->
    Record = a_rr(~"d.example.com", {192, 0, 2, 2}),
    Entries = [Record, json_a(~"a.example.com"), Record],
    Records = decode_records(Entries),
    ?assertMatch([#dns_rr{name = ~"a.example.com"}, Record], Records).

zone_context_filters_json_records(_) ->
    Options = #{match_empty => true, allow => [~"AMS"]},
    application:set_env(erldns, zones, #{context_options => Options}),
    Json = json_a(~"example.com"),
    Served = [
        a_rr(~"example.com", {192, 0, 2, 1}),
        Json,
        Json#{~"context" => null},
        Json#{~"context" => []},
        Json#{~"context" => [~"TKO", ~"AMS"]}
    ],
    %% Not a JSON object, so logged as unsupported and dropped before the pipes
    NotAnObject = ~"not an object",
    Entries = Served ++ [NotAnObject, Json#{~"context" => [~"TKO"]}],
    ?assertMatch(Served, run_pipes([erldns_zone_context], Entries)),
    application:set_env(erldns, zones, #{context_options => #{allow => [~"AMS"]}}),
    ?assertMatch([_, _, _, _], run_pipes([erldns_zone_context], Entries)),
    application:unset_env(erldns, zones),
    ?assertMatch({[], [], [], _}, erldns_zone_pipeline:prepare([erldns_zone_context])).

zone_pipeline_kept_by_worker(_) ->
    start_pipeline_worker(#{pipeline => ?SAMPLE_PIPELINE}),
    Standard = fun erldns_zone_standard:decode_record/3,
    Sample = fun sample_custom_zone_pipe:decode_record/3,
    SampleEncode = fun sample_custom_zone_pipe:encode/1,
    ?assertMatch(
        {[Standard, Sample], [], [SampleEncode], _},
        persistent_term:get(erldns_zone_pipeline)
    ),
    ?assertEqual(not_implemented, gen_server:call(erldns_zone_pipeline_worker, unexpected)),
    ok = gen_server:cast(erldns_zone_pipeline_worker, unexpected),
    stop_pipeline_worker(),
    ?assertEqual(undefined, persistent_term:get(erldns_zone_pipeline, undefined)).

zone_pipeline_without_worker(_) ->
    eventually(fun() -> undefined =:= whereis(erldns_zone_pipeline_worker) end),
    ?assertEqual(undefined, persistent_term:get(erldns_zone_pipeline, undefined)),
    Options = #{allow => [~"AMS"]},
    Config = #{pipeline => ?SAMPLE_PIPELINE, context_options => Options},
    application:set_env(erldns, zones, Config),
    Zone = sample_zone([~"AMS"]),
    Hidden = sample_zone([~"TKO"]),
    ?assertMatch(
        #zone{records = [#dns_rr{}, #dns_rr{type = 40000}]}, erldns_zones:decode(Zone)
    ),
    ?assertMatch(#zone{records = [_]}, erldns_zones:decode(Hidden)).

context_options_read_when_worker_starts(_) ->
    Pipeline = ?SAMPLE_PIPELINE,
    start_pipeline_worker(#{pipeline => Pipeline, context_options => #{allow => [~"AMS"]}}),
    application:set_env(erldns, zones, #{
        pipeline => Pipeline, context_options => #{allow => [~"TKO"]}
    }),
    Zone = sample_zone([~"AMS"]),
    ?assertMatch(#zone{records = [_, _]}, erldns_zones:decode(Zone)),
    stop_pipeline_worker().

%% The options as the worker prepared them, and without the worker as the configuration gives them
zone_pipeline_opts(_) ->
    Pipeline = ?SAMPLE_PIPELINE,
    start_pipeline_worker(#{pipeline => Pipeline, context_options => #{allow => [~"AMS"]}}),
    application:set_env(erldns, zones, #{
        pipeline => Pipeline, context_options => #{allow => [~"TKO"]}
    }),
    ?assertMatch(#{scope := zone}, erldns_zone_pipeline:get_opts()),
    ?assertEqual([~"AMS"], allowed_contexts(erldns_zone_pipeline:get_opts())),
    stop_pipeline_worker(),
    ?assertEqual([~"TKO"], allowed_contexts(erldns_zone_pipeline:get_opts())).

allowed_contexts(#{erldns_zone_context := {_, Allow}}) ->
    sets:to_list(Allow).

zone_pipes_see_zone_file_records(Config) ->
    start_pipeline_worker(#{pipeline => [spy(), erldns_zone_standard]}),
    DataDir = proplists:get_value(data_dir, Config),
    Path = filename:join(DataDir, "example.zone"),
    [#zone{records = Records}] = erldns_zone_loader_worker:do_load_file(Path, DataDir, true),
    {Entries, Opts} = spied(),
    ?assert(lists:all(fun(Entry) -> is_record(Entry, dns_rr) end, Entries)),
    ?assertEqual(lists:usort(Entries), Records),
    ?assertMatch(#{scope := zone, zone_name := ~"example.com."}, Opts),
    stop_pipeline_worker().

zone_pipe_encodes_its_records(_) ->
    eventually(fun() -> undefined =:= whereis(erldns_zone_cache) end),
    {ok, _} = erldns_zone_cache:start_link(),
    start_pipeline_worker(#{pipeline => [erldns_zone_standard, sample_custom_zone_pipe]}),
    #zone{records = Records} = erldns_zones:decode(sample_zone([])),
    %% No pipe encodes this type, so it is left out
    Unknown = #dns_rr{name = ~"u.example.com", type = 40001, ttl = 60, data = ~"data"},
    Zone = erldns_zones:build_zone(~"example.com", ~"", [Unknown | Records], []),
    ok = erldns_zone_cache:put_zone(Zone),
    #{~"erldns" := #{~"zone" := #{~"records" := Json}}} = erldns_zones:encode(cached(Zone)),
    ?assertMatch(
        [
            #{~"name" := ~"a.example.com.", ~"type" := ~"A"},
            #{~"name" := ~"s.example.com.", ~"type" := ~"SAMPLE", ~"content" := ~"example.net"}
        ],
        lists:sort(fun(A, B) -> maps:get(~"name", A) =< maps:get(~"name", B) end, Json)
    ),
    stop_pipeline_worker(),
    gen_server:stop(erldns_zone_cache).

%% The pipes get the caller's options, with the zone's own name and version over the caller's
zone_pipes_see_the_callers_opts(_) ->
    start_pipeline_worker(#{pipeline => [spy(), erldns_zone_standard]}),
    Json = json_a(~"a.example.com"),
    Zone = #{~"name" => ~"example.com", ~"sha" => ~"abc", ~"records" => [Json]},
    ?assertMatch(#zone{records = [_]}, erldns_zones:decode(Zone, #{extra => 1})),
    ?assertMatch(
        #{extra := 1, scope := zone, zone_name := ~"example.com", version := ~"abc"},
        spied_opts()
    ),
    _ = erldns_zones:decode(Zone, #{scope => partial}),
    ?assertMatch(#{scope := partial}, spied_opts()),
    _ = erldns_zones:decode(Zone, #{zone_name => ~"example.net", version => ~"other"}),
    ?assertMatch(#{zone_name := ~"example.com", version := ~"abc"}, spied_opts()),
    ?assertMatch([_], decode_records([Json])),
    ?assertMatch(#{scope := partial, version := ~"", zone_name := ~"example.com"}, spied_opts()),
    stop_pipeline_worker().

%% The options as the last pipe left them, after the records are sorted and deduplicated
zone_pipes_hand_back_their_opts(_) ->
    Count = fun(Entries, Opts) -> {Entries, Opts#{count => length(Entries)}} end,
    start_pipeline_worker(#{pipeline => [erldns_zone_standard, Count]}),
    Json = json_a(~"a.example.com"),
    Zone = #{~"name" => ~"example.com", ~"sha" => ~"abc", ~"records" => [Json, Json]},
    ?assertMatch(
        {#zone{records = [_]}, #{count := 2, extra := 1, scope := zone}},
        erldns_zones:decode_with_opts(Zone, #{extra => 1})
    ),
    ?assertMatch(
        {[#dns_rr{}], #{count := 1, scope := partial, zone_name := ~"example.com"}},
        erldns_zones:decode_records_with_opts([Json], #{zone_name => ~"example.com"})
    ),
    ?assertError({invalid_zone, [~"name"]}, erldns_zones:decode_with_opts(#{~"name" => x}, #{})),
    ?assertError(invalid_zone, erldns_zones:decode_with_opts(not_a_zone, #{})),
    stop_pipeline_worker().

%% A decode_record/3 after decoding keeps a key of the record's JSON in the options, and a
%% decode/2, though listed before it, runs after it and copies the record to the other names
zone_pipeline_from_config(_) ->
    Keep = fun
        (#{~"extra_names" := Names}, #dns_rr{} = Record, Opts) ->
            Copies = maps:get(copies, Opts, []),
            {Record, Opts#{copies => [{Record, Names} | Copies]}};
        (_, Entry, _) ->
            Entry
    end,
    Copy = fun(Entries, Opts) ->
        Copies = maps:get(copies, Opts, []),
        Entries ++ [Record#dns_rr{name = Name} || {Record, Names} <- Copies, Name <- Names]
    end,
    Pipeline = [erldns_zone_context, Copy, erldns_zone_standard, sample_custom_zone_pipe, Keep],
    start_pipeline_worker(#{pipeline => Pipeline}),
    Copied = (json_a(~"p.example.com"))#{~"extra_names" => [~"q.example.com"]},
    #{~"records" := Records} = Zone = sample_zone([]),
    #zone{records = Decoded} = erldns_zones:decode(Zone#{~"records" := [Copied | Records]}),
    ?assertMatch(
        [
            #dns_rr{name = ~"a.example.com"},
            #dns_rr{name = ~"p.example.com", type = ?DNS_TYPE_A},
            #dns_rr{name = ~"q.example.com", type = ?DNS_TYPE_A},
            #dns_rr{type = 40000}
        ],
        Decoded
    ),
    ?assertMatch([_], erldns_zone_pipeline:encoders()),
    ?assertMatch([_, _], decode_records([Copied])),
    stop_pipeline_worker().

zone_pipeline_bad_config(_) ->
    erlang:process_flag(trap_exit, true),
    eventually(fun() -> undefined =:= whereis(erldns_zone_pipeline_worker) end),
    Codec = ?FUNCTION_NAME,
    meck:new(Codec, [non_strict]),
    meck:expect(Codec, decode, fun(_) -> not_implemented end),
    meck:expect(Codec, encode, fun(_) -> not_implemented end),
    BadConfigs = [
        {#{codecs => []}, {badconfig, codecs_moved_to_pipeline}},
        {
            #{context_options => [{allow, [~"AMS"]}]},
            {badconfig, {invalid_context_options, [{allow, [~"AMS"]}]}}
        },
        {
            #{pipeline => erldns_zone_standard},
            {badconfig, {invalid_pipeline, erldns_zone_standard}}
        },
        {#{pipeline => [this_module_does_not_exist]}, {badpipe, {module, nofile}}},
        {#{pipeline => [Codec]}, {badpipe, {module_does_not_export_decode, Codec}}}
    ],
    try
        lists:foreach(
            fun({ZonesConfig, Reason}) ->
                application:set_env(erldns, zones, ZonesConfig),
                ?assertMatch({error, {Reason, _}}, erldns_zone_pipeline_worker:start_link())
            end,
            BadConfigs
        )
    after
        meck:unload(Codec)
    end.

json_record_openpgpkey_to_erlang(_) ->
    Name = ~"_openpgpkey.example.com",
    PgpData = base64:encode(<<1, 2, 3, 4, 5>>),
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_OPENPGPKEY,
            data = #dns_rrdata_openpgpkey{data = <<1, 2, 3, 4, 5>>},
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"OPENPGPKEY",
            ~"ttl" => 3600,
            ~"data" => #{~"data" => PgpData},
            ~"context" => null
        })
    ),
    %% Negative case: invalid base64 data
    ?assertEqual(
        not_implemented,
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"OPENPGPKEY",
            ~"ttl" => 3600,
            ~"data" => #{~"data" => <<"invalid_base64!!!">>},
            ~"context" => null
        })
    ).

json_record_smimea_to_erlang(_) ->
    Name = ~"_smimecert.example.com",
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_SMIMEA,
            data =
                #dns_rrdata_smimea{
                    usage = 3,
                    selector = 1,
                    matching_type = 1,
                    certificate = binary:decode_hex(
                        ~"DE38C1C08EB239D76B45DA575C70151CE7DA13A935BF5FB887B4E43664D6F728"
                    )
                },
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"SMIMEA",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"usage" => 3,
                ~"selector" => 1,
                ~"matching_type" => 1,
                ~"certificate" =>
                    ~"DE38C1C08EB239D76B45DA575C70151CE7DA13A935BF5FB887B4E43664D6F728"
            },
            ~"context" => null
        })
    ),
    %% Negative case: invalid base64 data
    ?assertEqual(
        not_implemented,
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"OPENPGPKEY",
            ~"ttl" => 3600,
            ~"data" => #{~"data" => <<"invalid_base64!!!">>},
            ~"context" => null
        })
    ),
    %% Negative case: invalid hex data (odd number of characters)
    ?assertEqual(
        not_implemented,
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"SMIMEA",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"usage" => 3,
                ~"selector" => 1,
                ~"matching_type" => 1,
                ~"certificate" => ~"DE38C1C08EB239D76B45DA575C70151CE7DA13A935BF5FB887B4E43664D6F72"
            },
            ~"context" => null
        })
    ),
    %% Negative case: invalid hex characters
    ?assertEqual(
        not_implemented,
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"SMIMEA",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"usage" => 3,
                ~"selector" => 1,
                ~"matching_type" => 1,
                ~"certificate" => ~"INVALID_HEX_DATA!!!"
            },
            ~"context" => null
        })
    ).

json_record_uri_to_erlang(_) ->
    Name = ~"example.com",
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_URI,
            data =
                #dns_rrdata_uri{
                    priority = 10,
                    weight = 5,
                    target = ~"https://example.com/path"
                },
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"URI",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"priority" => 10,
                ~"weight" => 5,
                ~"target" => ~"https://example.com/path"
            },
            ~"context" => null
        })
    ).

json_record_wallet_to_erlang(_) ->
    Name = ~"example.com",
    WalletData = [~"BTC", ~"abcdefghijklmnopqrstuvwxyz"],
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_WALLET,
            data = #dns_rrdata_wallet{data = WalletData},
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"WALLET",
            ~"ttl" => 3600,
            ~"data" => #{~"data" => WalletData},
            ~"context" => null
        })
    ).

json_record_eui48_to_erlang(_) ->
    Name = ~"example.com",
    AddressHex = ~"001122334455",
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_EUI48,
            data = #dns_rrdata_eui48{address = <<0, 17, 34, 51, 68, 85>>},
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"EUI48",
            ~"ttl" => 3600,
            ~"data" => #{~"address" => AddressHex},
            ~"context" => null
        })
    ),
    %% Negative case: invalid hex (wrong length - not 12 hex chars = 6 bytes)
    ?assertEqual(
        not_implemented,
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"EUI48",
            ~"ttl" => 3600,
            %% 11 chars instead of 12
            ~"data" => #{~"address" => ~"00112233445"},
            ~"context" => null
        })
    ),
    %% Negative case: invalid hex characters
    ?assertEqual(
        not_implemented,
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"EUI48",
            ~"ttl" => 3600,
            ~"data" => #{~"address" => ~"INVALID_HEX"},
            ~"context" => null
        })
    ).

json_record_eui64_to_erlang(_) ->
    Name = ~"example.com",
    AddressHex = ~"0011223344556677",
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_EUI64,
            data = #dns_rrdata_eui64{address = <<0, 17, 34, 51, 68, 85, 102, 119>>},
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"EUI64",
            ~"ttl" => 3600,
            ~"data" => #{~"address" => AddressHex},
            ~"context" => null
        })
    ),
    %% Negative case: invalid hex (wrong length - not 16 hex chars = 8 bytes)
    ?assertEqual(
        not_implemented,
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"EUI64",
            ~"ttl" => 3600,
            %% 15 chars instead of 16
            ~"data" => #{~"address" => ~"001122334455667"},
            ~"context" => null
        })
    ),
    %% Negative case: invalid hex characters
    ?assertEqual(
        not_implemented,
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"EUI64",
            ~"ttl" => 3600,
            ~"data" => #{~"address" => ~"INVALID_HEX_DATA"},
            ~"context" => null
        })
    ).

json_record_csync_to_erlang(_) ->
    Name = ~"example.com",
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_CSYNC,
            data =
                #dns_rrdata_csync{
                    soa_serial = 12345,
                    flags = 0,
                    types = [1, 2, 28]
                },
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"CSYNC",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"soa_serial" => 12345,
                ~"flags" => 0,
                ~"types" => [1, 2, 28]
            },
            ~"context" => null
        })
    ).

json_record_dsync_to_erlang(_) ->
    Name = ~"example.com",
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_DSYNC,
            data =
                #dns_rrdata_dsync{
                    rrtype = 1,
                    scheme = 1,
                    port = 443,
                    target = ~"target.example.com"
                },
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"DSYNC",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"rrtype" => 1,
                ~"scheme" => 1,
                ~"port" => 443,
                ~"target" => ~"target.example.com"
            },
            ~"context" => null
        })
    ).

json_record_zonemd_to_erlang(_) ->
    Name = ~"example.com",
    % SHA384 produces 48 bytes (96 hex chars) - using correct hash from dns_erlang test
    HashHex =
        <<"F8857A5A89EF49FFC2EBE05F2718735EE574AC9FE68F473083F0F54BFA39C81801E4367FEFF3DEA0C14F57283A7C66AD">>,
    ?assertEqual(
        #dns_rr{
            name = Name,
            type = ?DNS_TYPE_ZONEMD,
            data =
                #dns_rrdata_zonemd{
                    serial = 2025121100,
                    scheme = 1,
                    algorithm = ?DNS_ZONEMD_ALG_SHA384,
                    hash = binary:decode_hex(HashHex)
                },
            ttl = 3600
        },
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"ZONEMD",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"serial" => 2025121100,
                ~"scheme" => 1,
                ~"algorithm" => ?DNS_ZONEMD_ALG_SHA384,
                ~"hash" => HashHex
            },
            ~"context" => null
        })
    ),
    %% Negative case: invalid hex (odd number of characters)
    ?assertEqual(
        not_implemented,
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"ZONEMD",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"serial" => 2025121100,
                ~"scheme" => 1,
                ~"algorithm" => ?DNS_ZONEMD_ALG_SHA384,
                ~"hash" =>
                    <<"F8857A5A89EF49FFC2EBE05F2718735EE574AC9FE68F473083F0F54BFA39C81801E4367FEFF3DEA0C14F57283A7C66A">>
            },
            ~"context" => null
        })
    ),
    %% Negative case: invalid hex characters
    ?assertEqual(
        not_implemented,
        erldns_zone_standard:json_record_to_erlang(#{
            ~"name" => Name,
            ~"type" => ~"ZONEMD",
            ~"ttl" => 3600,
            ~"data" => #{
                ~"serial" => 2025121100,
                ~"scheme" => 1,
                ~"algorithm" => ?DNS_ZONEMD_ALG_SHA384,
                ~"hash" => <<"INVALID_HEX_DATA!!!">>
            },
            ~"context" => null
        })
    ).

encode_decode_svcb(_) ->
    Name = unique_name(?FUNCTION_NAME),
    Record = #dns_rr{
        name = Name,
        type = ?DNS_TYPE_SVCB,
        data =
            #dns_rrdata_svcb{
                svc_priority = 0,
                target_name = <<"target.", Name/binary>>,
                svc_params = #{}
            },
        ttl = 120
    },
    RecordWithParams = #dns_rr{
        name = Name,
        type = ?DNS_TYPE_SVCB,
        data =
            #dns_rrdata_svcb{
                svc_priority = 1,
                target_name = <<"target.", Name/binary>>,
                svc_params = #{
                    ?DNS_SVCB_PARAM_PORT => 8080,
                    3232 => ~"custom\"text"
                }
            },
        ttl = 3600
    },
    Zone = erldns_zones:build_zone(Name, ~"ver", [Record, RecordWithParams], []),
    erldns_zone_cache:put_zone(Zone),
    Encoded = erldns_zones:encode(cached(Zone), #{mode => zone_records_to_json}),
    ?assertMatch([_, _], Encoded),
    [EncodedRecord, EncodedRecordWithParams] = lists:sort(Encoded),
    ?assertMatch(#{~"type" := ~"SVCB", ~"name" := _, ~"ttl" := 120}, EncodedRecord),
    ?assertMatch(#{~"type" := ~"SVCB", ~"name" := _, ~"ttl" := 3600}, EncodedRecordWithParams),
    Content = maps:get(~"content", EncodedRecordWithParams),
    ?assertNotMatch(
        nomatch, string:find(Content, ~"port=\"8080\" key3232=\"custom\\\"text"), Content
    ).

encode_decode_https(_) ->
    Name = unique_name(?FUNCTION_NAME),
    Record = #dns_rr{
        name = Name,
        type = ?DNS_TYPE_HTTPS,
        data =
            #dns_rrdata_https{
                svc_priority = 0,
                target_name = ~".",
                svc_params = #{}
            },
        ttl = 3600
    },
    RecordWithParams = #dns_rr{
        name = Name,
        type = ?DNS_TYPE_HTTPS,
        data =
            #dns_rrdata_https{
                svc_priority = 1,
                target_name = ~".",
                svc_params = #{?DNS_SVCB_PARAM_ALPN => [~"h2", ~"h3"]}
            },
        ttl = 3600
    },
    Zone = erldns_zones:build_zone(Name, ~"ver", [Record, RecordWithParams], []),
    erldns_zone_cache:put_zone(Zone),
    Encoded = erldns_zones:encode(cached(Zone), #{mode => zone_records_to_json}),
    ?assertMatch([_, _], Encoded),
    [EncodedRecord, EncodedRecordWithParams] = lists:sort(Encoded),
    ?assertMatch(#{~"type" := ~"HTTPS", ~"name" := _, ~"ttl" := 3600}, EncodedRecord),
    ?assertMatch(#{~"type" := ~"HTTPS", ~"name" := _, ~"ttl" := 3600}, EncodedRecordWithParams).

encode_decode_openpgpkey(_) ->
    PidStr = pid_to_list(self()),
    UniqueId = erlang:phash2(PidStr),
    Name = erlang:iolist_to_binary([
        ~"_openpgpkey.encode-decode-openpgpkey-", integer_to_binary(UniqueId), ~".com"
    ]),
    Record = #dns_rr{
        name = Name,
        type = ?DNS_TYPE_OPENPGPKEY,
        data = #dns_rrdata_openpgpkey{data = <<1, 2, 3, 4, 5>>},
        ttl = 3600
    },
    Zone = erldns_zones:build_zone(Name, ~"", [Record], []),
    erldns_zone_cache:put_zone(Zone),
    Encoded = erldns_zones:encode(cached(Zone), #{mode => zone_records_to_json}),
    ?assertMatch([_], Encoded),
    [EncodedRecord] = Encoded,
    ?assertMatch(#{~"type" := ~"OPENPGPKEY", ~"name" := _, ~"ttl" := 3600}, EncodedRecord).

encode_decode_smimea(_) ->
    PidStr = pid_to_list(self()),
    UniqueId = erlang:phash2(PidStr),
    Name = erlang:iolist_to_binary([
        ~"_smimecert.encode-decode-smimea-", integer_to_binary(UniqueId), ~".com"
    ]),
    Record = #dns_rr{
        name = Name,
        type = ?DNS_TYPE_SMIMEA,
        data =
            #dns_rrdata_smimea{
                usage = 3,
                selector = 1,
                matching_type = 1,
                certificate = binary:decode_hex(
                    ~"DE38C1C08EB239D76B45DA575C70151CE7DA13A935BF5FB887B4E43664D6F728"
                )
            },
        ttl = 3600
    },
    Zone = erldns_zones:build_zone(Name, ~"", [Record], []),
    erldns_zone_cache:put_zone(Zone),
    Encoded = erldns_zones:encode(cached(Zone), #{mode => zone_records_to_json}),
    ?assertMatch([_], Encoded),
    [EncodedRecord] = Encoded,
    ?assertMatch(#{~"type" := ~"SMIMEA", ~"name" := _, ~"ttl" := 3600}, EncodedRecord).

encode_decode_uri(_) ->
    Name = unique_name(?FUNCTION_NAME),
    Record = #dns_rr{
        name = Name,
        type = ?DNS_TYPE_URI,
        data =
            #dns_rrdata_uri{
                priority = 10,
                weight = 5,
                target = ~"https://example.com/path"
            },
        ttl = 3600
    },
    Zone = erldns_zones:build_zone(Name, ~"", [Record], []),
    erldns_zone_cache:put_zone(Zone),
    Encoded = erldns_zones:encode(cached(Zone), #{mode => zone_records_to_json}),
    ?assertMatch([_], Encoded),
    [EncodedRecord] = Encoded,
    ?assertMatch(#{~"type" := ~"URI", ~"name" := _, ~"ttl" := 3600}, EncodedRecord).

encode_decode_wallet(_) ->
    Name = unique_name(?FUNCTION_NAME),
    Record = #dns_rr{
        name = Name,
        type = ?DNS_TYPE_WALLET,
        data = #dns_rrdata_wallet{data = [~"BTC", ~"abcdefghijklmnopqrstuvwxyz"]},
        ttl = 3600
    },
    Zone = erldns_zones:build_zone(Name, ~"", [Record], []),
    erldns_zone_cache:put_zone(Zone),
    Encoded = erldns_zones:encode(cached(Zone), #{mode => zone_records_to_json}),
    ?assertMatch([_], Encoded),
    [EncodedRecord] = Encoded,
    ?assertMatch(#{~"type" := ~"WALLET", ~"name" := _, ~"ttl" := 3600}, EncodedRecord).

encode_decode_eui48(_) ->
    Name = unique_name(?FUNCTION_NAME),
    Record = #dns_rr{
        name = Name,
        type = ?DNS_TYPE_EUI48,
        data = #dns_rrdata_eui48{address = <<0, 17, 34, 51, 68, 85>>},
        ttl = 3600
    },
    Zone = erldns_zones:build_zone(Name, ~"", [Record], []),
    erldns_zone_cache:put_zone(Zone),
    Encoded = erldns_zones:encode(cached(Zone), #{mode => zone_records_to_json}),
    ?assertMatch([_], Encoded),
    [EncodedRecord] = Encoded,
    ?assertMatch(#{~"type" := ~"EUI48", ~"name" := _, ~"ttl" := 3600}, EncodedRecord).

encode_decode_eui64(_) ->
    Name = unique_name(?FUNCTION_NAME),
    Record = #dns_rr{
        name = Name,
        type = ?DNS_TYPE_EUI64,
        data = #dns_rrdata_eui64{address = <<0, 17, 34, 51, 68, 85, 102, 119>>},
        ttl = 3600
    },
    Zone = erldns_zones:build_zone(Name, ~"", [Record], []),
    erldns_zone_cache:put_zone(Zone),
    Encoded = erldns_zones:encode(cached(Zone), #{mode => zone_records_to_json}),
    ?assertMatch([_], Encoded),
    [EncodedRecord] = Encoded,
    ?assertMatch(#{~"type" := ~"EUI64", ~"name" := _, ~"ttl" := 3600}, EncodedRecord).

encode_decode_csync(_) ->
    Name = unique_name(?FUNCTION_NAME),
    Record = #dns_rr{
        name = Name,
        type = ?DNS_TYPE_CSYNC,
        data =
            #dns_rrdata_csync{
                soa_serial = 12345,
                flags = 0,
                types = [1, 2, 28]
            },
        ttl = 3600
    },
    Zone = erldns_zones:build_zone(Name, ~"", [Record], []),
    erldns_zone_cache:put_zone(Zone),
    Encoded = erldns_zones:encode(cached(Zone), #{mode => zone_records_to_json}),
    ?assertMatch([_], Encoded),
    [EncodedRecord] = Encoded,
    ?assertMatch(#{~"type" := ~"CSYNC", ~"name" := _, ~"ttl" := 3600}, EncodedRecord).

encode_decode_dsync(_) ->
    Name = unique_name(?FUNCTION_NAME),
    Record = #dns_rr{
        name = Name,
        type = ?DNS_TYPE_DSYNC,
        data =
            #dns_rrdata_dsync{
                rrtype = 1,
                scheme = 1,
                port = 443,
                target = ~"target.example.com"
            },
        ttl = 3600
    },
    Zone = erldns_zones:build_zone(Name, ~"", [Record], []),
    erldns_zone_cache:put_zone(Zone),
    Encoded = erldns_zones:encode(cached(Zone), #{mode => zone_records_to_json}),
    ?assertMatch([_], Encoded),
    [EncodedRecord] = Encoded,
    ?assertMatch(#{~"type" := ~"DSYNC", ~"name" := _, ~"ttl" := 3600}, EncodedRecord).

encode_decode_zonemd(_) ->
    Name = unique_name(?FUNCTION_NAME),
    % SHA384 produces 48 bytes (96 hex chars) - using correct hash from dns_erlang test
    HashHex =
        <<"F8857A5A89EF49FFC2EBE05F2718735EE574AC9FE68F473083F0F54BFA39C81801E4367FEFF3DEA0C14F57283A7C66AD">>,
    Hash = binary:decode_hex(HashHex),
    Record = #dns_rr{
        name = Name,
        type = ?DNS_TYPE_ZONEMD,
        data =
            #dns_rrdata_zonemd{
                serial = 2025121100,
                scheme = 1,
                algorithm = ?DNS_ZONEMD_ALG_SHA384,
                hash = Hash
            },
        ttl = 3600
    },
    Zone = erldns_zones:build_zone(Name, ~"", [Record], []),
    erldns_zone_cache:put_zone(Zone),
    Encoded = erldns_zones:encode(cached(Zone), #{mode => zone_records_to_json}),
    ?assertMatch([_], Encoded),
    [EncodedRecord] = Encoded,
    ?assertMatch(#{~"type" := ~"ZONEMD", ~"name" := _, ~"ttl" := 3600}, EncodedRecord).

defaults(_) ->
    ?assertMatch(0, erldns_zone_loader:load_zones()).

bad_config(_) ->
    LoadConfig = #{strict => very_invalid},
    ?assertError({badconfig, _}, erldns_zone_loader:load_zones(LoadConfig)).

strict_true(_) ->
    LoadConfig = #{strict => true},
    ?assertError({badconfig, enoent}, erldns_zone_loader:load_zones(LoadConfig)).

strict_false(_) ->
    LoadConfig = #{strict => false},
    ?assertMatch(0, erldns_zone_loader:load_zones(LoadConfig)).

strict_passes(Config) ->
    DataDir = proplists:get_value(data_dir, Config),
    Path = filename:join(DataDir, "good.json"),
    LoadConfig = #{path => Path},
    ?assertMatch(0, erldns_zone_loader:load_zones(LoadConfig)).

one_bad_zone(Config) ->
    DataDir = proplists:get_value(data_dir, Config),
    LoadConfig = #{path => DataDir},
    ?assertError(_, erldns_zone_loader:load_zones(LoadConfig)).

bad_json(Config) ->
    DataDir = proplists:get_value(data_dir, Config),
    Path = filename:join(DataDir, "bad_json.json"),
    LoadConfig = #{path => Path},
    ?assertError([{json_error, _}], erldns_zone_loader:load_zones(LoadConfig)).

bad_json_not_list(Config) ->
    DataDir = proplists:get_value(data_dir, Config),
    Path = filename:join(DataDir, "json_not_list.json"),
    LoadConfig = #{path => Path},
    ?assertError([{invalid_zone_file, _}], erldns_zone_loader:load_zones(LoadConfig)).

valid_zones(Config) ->
    DataDir = proplists:get_value(data_dir, Config),
    Path = filename:join(DataDir, "standard.json"),
    LoadConfig = #{path => Path},
    ?assertMatch(1, erldns_zone_loader:load_zones(LoadConfig)).

load_dnssec_zone(Config) ->
    DataDir = proplists:get_value(data_dir, Config),
    Path = filename:join(DataDir, "dnssec-zone.json"),
    LoadConfig = #{path => Path, strict => true},
    ?assertMatch(1, erldns_zone_loader:load_zones(LoadConfig)).

wildcard_loose(Config) ->
    DataDir = proplists:get_value(data_dir, Config),
    LoadConfig = #{strict => false, path => DataDir},
    ?assertMatch(3, erldns_zone_loader:load_zones(LoadConfig)).

load_zonefile(Config) ->
    DataDir = proplists:get_value(data_dir, Config),
    Path = filename:join(DataDir, "example.zone"),
    LoadConfig = #{path => Path, format => zonefile},
    ?assertMatch(1, erldns_zone_loader:load_zones(LoadConfig)).

load_zonefile_drops_duplicate_records(Config) ->
    PrivDir = proplists:get_value(priv_dir, Config),
    Path = filename:join(PrivDir, "duplicates.zone"),
    Soa = ~"@ IN SOA ns1.example.com. admin.example.com. 1 3600 1800 604800 86400\n",
    A = ~"@ IN A 192.0.2.1\n",
    ok = file:write_file(Path, [~"$ORIGIN example.com.\n$TTL 3600\n", Soa, A, A]),
    [Zone] = erldns_zone_loader_worker:do_load_file(Path, PrivDir, true),
    ?assertMatch(#zone{record_count = 2, records = [_, _]}, Zone).

%% Exercises `do_load_file/3` (extension dispatch + zonefile parsing) without the getter/supervisor.
worker_do_load_file_zonefile(Config) ->
    DataDir = proplists:get_value(data_dir, Config),
    Path = filename:join(DataDir, "example.zone"),
    [Zone] = erldns_zone_loader_worker:do_load_file(Path, DataDir, true),
    ?assert(
        lists:any(
            fun
                (#dns_rr{type = ?DNS_TYPE_SOA}) -> true;
                (_) -> false
            end,
            Zone#zone.records
        )
    ),
    ?assert(Zone#zone.record_count > 0).

worker_do_load_file_json(Config) ->
    DataDir = proplists:get_value(data_dir, Config),
    Path = filename:join(DataDir, "standard.json"),
    [Zone] = erldns_zone_loader_worker:do_load_file(Path, DataDir, true),
    ?assert(
        lists:any(
            fun
                (#dns_rr{type = ?DNS_TYPE_SOA}) -> true;
                (_) -> false
            end,
            Zone#zone.records
        )
    ).

load_zonefile_binary(Config) ->
    DataDir = proplists:get_value(data_dir, Config),
    Path = filename:join(DataDir, ~"example.zone"),
    LoadConfig = #{path => Path, format => zonefile},
    ?assertMatch(1, erldns_zone_loader:load_zones(LoadConfig)).

load_zonefile_format_auto(Config) ->
    DataDir = proplists:get_value(data_dir, Config),
    % Test auto-detection with .zone extension
    Path = filename:join(DataDir, "example.zone"),
    LoadConfig1 = #{path => Path, format => auto},
    ?assertMatch(1, erldns_zone_loader:load_zones(LoadConfig1)),
    % Test auto-detection with .json extension
    JsonPath = filename:join(DataDir, "standard.json"),
    LoadConfig2 = #{path => JsonPath, format => auto},
    ?assertMatch(1, erldns_zone_loader:load_zones(LoadConfig2)).

load_zonefile_rfc3597(Config) ->
    DataDir = proplists:get_value(data_dir, Config),
    Path = filename:join(DataDir, "rfc3597.zone"),
    LoadConfig = #{path => Path, format => zonefile, strict => false},
    ?assertMatch(1, erldns_zone_loader:load_zones(LoadConfig)).

load_zonefile_with_custom_decoder(Config) ->
    DataDir = proplists:get_value(data_dir, Config),
    Path = filename:join(DataDir, "rfc3597.zone"),
    LoadConfig = #{path => Path, format => zonefile},
    Result = erldns_zone_loader:load_zones(LoadConfig),
    ?assertMatch(1, Result),
    Records = erldns_zone_cache:get_zone_records(~"example-rfc3597.com"),
    %% RFC 3597 hex RDATA is stored as binary: sample_custom_zone_pipe gets the record already
    %% decoded, and leaves it as it is.
    ?assert(
        lists:any(
            fun
                (#dns_rr{data = Data}) when is_binary(Data) ->
                    case json:decode(Data) of
                        #{
                            ~"type" := ~"SAMPLE",
                            ~"data" := #{~"dname" := ~"example.net"}
                        } ->
                            true;
                        _ ->
                            false
                    end;
                (_) ->
                    false
            end,
            Records
        )
    ).

load_zonefile_with_dnssec(Config) ->
    DataDir = proplists:get_value(data_dir, Config),
    Path = filename:join(DataDir, "dnssec.zone"),
    LoadConfig = #{path => Path, keys_path => DataDir, format => zonefile},
    Result = erldns_zone_loader:load_zones(LoadConfig),
    ?assertMatch(1, Result),
    Zone = erldns_zone_cache:lookup_zone(~"a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11.com"),
    ?assertMatch([_ | _], Zone#zone.keysets).

empty_directory(Config) ->
    PrivDir = proplists:get_value(priv_dir, Config),
    EmptyDir = filename:join(PrivDir, "empty_dir"),
    ok = filelib:ensure_dir(filename:join(EmptyDir, "dummy")),
    LoadConfig = #{path => EmptyDir, strict => false},
    Result = erldns_zone_loader:load_zones(LoadConfig),
    ?assertMatch(0, Result).

zonefile_format_directory(Config) ->
    DataDir = proplists:get_value(data_dir, Config),
    LoadConfig = #{path => DataDir, format => zonefile, strict => false},
    Result = erldns_zone_loader:load_zones(LoadConfig),
    % Should find at least example.zone, rfc3597.zone
    ?assertMatch(N when N >= 2, Result).

auto_format_directory(Config) ->
    % Test auto format with directory - should find both .json and .zone files
    DataDir = proplists:get_value(data_dir, Config),
    LoadConfig = #{path => DataDir, format => auto, strict => false},
    Result = erldns_zone_loader:load_zones(LoadConfig),
    % Should find multiple files (both json and zone)
    ?assertMatch(N when N >= 3, Result).

error_handling_strict(Config) ->
    % Test error handling in strict mode - should return error
    DataDir = proplists:get_value(data_dir, Config),
    BadPath = filename:join(DataDir, "nonexistent.json"),
    LoadConfig = #{path => BadPath, strict => true},
    ?assertError({badconfig, _}, erldns_zone_loader:load_zones(LoadConfig)).

error_handling_non_strict(Config) ->
    % Test error handling in non-strict mode - should return count (0) even with errors
    % This tests lines 169-175 (non-strict error handling path)
    PrivDir = proplists:get_value(priv_dir, Config),
    % Create a directory with an invalid file
    TestDir = filename:join(PrivDir, "non_strict_error_test"),
    ok = filelib:ensure_dir(filename:join(TestDir, "dummy")),
    InvalidFile = filename:join(TestDir, "invalid.json"),
    ok = file:write_file(InvalidFile, ~"{invalid json"),
    LoadConfig = #{path => TestDir, format => json, strict => false},
    Result = erldns_zone_loader:load_zones(LoadConfig),
    % In non-strict mode, should return 0 instead of error
    ?assertMatch(0, Result).

multiple_errors(Config) ->
    % Test multiple error handling - second error should preserve first error
    % This tests the case where CurrentError is already set (line 153)
    % and the "still waiting for more replies" path (lines 187-190)
    PrivDir = proplists:get_value(priv_dir, Config),
    % Create a directory with multiple invalid files to trigger multiple errors
    TestDir = filename:join(PrivDir, "multi_error_test"),
    ok = filelib:ensure_dir(filename:join(TestDir, "dummy")),
    % Create multiple invalid JSON files - this will cause parallel processing
    % where multiple workers fail, testing the error accumulation logic
    InvalidFile1 = filename:join(TestDir, "invalid1.json"),
    InvalidFile2 = filename:join(TestDir, "invalid2.json"),
    ok = file:write_file(InvalidFile1, ~"{invalid json 1"),
    ok = file:write_file(InvalidFile2, ~"{invalid json 2"),
    LoadConfig = #{path => TestDir, format => json, strict => true},
    ?assertError([{json_error, _}, {json_error, _}], erldns_zone_loader:load_zones(LoadConfig)).

queued_requests(Config) ->
    erlang:process_flag(trap_exit, true),
    % Test queuing behavior when a request is already running
    % This tests lines 217-219 (queuing when running_call is not undefined)
    DataDir = proplists:get_value(data_dir, Config),
    Path = filename:join(DataDir, "standard.json"),
    LoadConfig = #{path => Path, strict => false},
    % Start first request in a separate process
    Self = self(),
    Ref1 = make_ref(),
    Ref2 = make_ref(),
    spawn_link(fun() ->
        Result1 = erldns_zone_loader:load_zones(LoadConfig),
        Self ! {Ref1, Result1}
    end),
    % Start second request immediately (should be queued)
    spawn_link(fun() ->
        Result2 = erldns_zone_loader:load_zones(LoadConfig),
        Self ! {Ref2, Result2}
    end),
    % Wait for both results
    receive
        {Ref1, R1} ->
            ?assertMatch(1, R1),
            ok
    after 10000 -> ct:fail("First request timed out")
    end,
    receive
        {Ref2, R2} ->
            ?assertMatch(1, R2),
            ok
    after 10000 -> ct:fail("Second request timed out")
    end.

% Test handling of unexpected gen_server calls
getter_coverage(_) ->
    Result = gen_server:call(erldns_zone_loader_getter, unexpected_message),
    ?assertMatch({error, not_implemented}, Result),
    gen_server:cast(erldns_zone_loader_getter, unexpected_message),
    timer:sleep(100),
    ?assert(erlang:is_process_alive(whereis(erldns_zone_loader_getter))).

cache_coverage(_) ->
    gen_server:call(erldns_zone_cache, anything),
    gen_server:cast(erldns_zone_cache, anything),
    ?assert(erlang:is_process_alive(whereis(erldns_zone_cache))).

lookup_zone(_) ->
    ?assertMatch(zone_not_found, erldns_zone_cache:lookup_zone(~"rand.example.net")),
    ?assertMatch(#zone{}, erldns_zone_cache:lookup_zone([~"example", ~"com"])),
    ?assertMatch(#zone{}, erldns_zone_cache:lookup_zone(~"example.com")),
    ?assertMatch(zone_not_found, erldns_zone_cache:lookup_zone(~"EXAMPLE.COM")).

get_zone_records(_) ->
    Zone = erldns_zone_cache:lookup_zone(~"example.com"),
    ?assertMatch([], erldns_zone_cache:get_zone_records(~"rand.example.net")),
    ?assertMatch([], erldns_zone_cache:get_zone_records(~"EXAMPLE.COM")),
    ?assertMatch(L when 9 =:= length(L), erldns_zone_cache:get_zone_records([~"example", ~"com"])),
    ?assertMatch(L when 9 =:= length(L), erldns_zone_cache:get_zone_records(~"example.com")),
    ?assertMatch(L when 9 =:= length(L), erldns_zone_cache:get_zone_records(Zone)).

get_records_by_name(_) ->
    NxName = dns_domain:to_lower(~"nxname.a1.example.net"),
    NxName2 = dns_domain:to_lower(~"nxname.a1.example.com"),
    Name = dns_domain:to_lower(~"a1.example.com"),
    Labels = dns_domain:split(dns_domain:to_lower(~"a1.example.com")),
    Zone = erldns_zone_cache:lookup_zone(~"example.com"),
    ?assertMatch([], erldns_zone_cache:get_records_by_name(NxName)),
    ?assertMatch([#dns_rr{}], erldns_zone_cache:get_records_by_name(Labels)),
    ?assertMatch([#dns_rr{}], erldns_zone_cache:get_records_by_name(Name)),
    ?assertMatch([], erldns_zone_cache:get_records_by_name(Zone, NxName)),
    ?assertMatch([], erldns_zone_cache:get_records_by_name(Zone, NxName2)),
    ?assertMatch([#dns_rr{}], erldns_zone_cache:get_records_by_name(Zone, Name)),
    ?assertMatch([#dns_rr{}], erldns_zone_cache:get_records_by_name(Zone, Labels)).

get_records_by_name_and_type(_) ->
    Type = ?DNS_TYPE_A,
    NxName = dns_domain:to_lower(~"nxname.a1.example.net"),
    Name = dns_domain:to_lower(~"a1.example.com"),
    Labels = dns_domain:split(dns_domain:to_lower(~"a1.example.com")),
    Zone = erldns_zone_cache:lookup_zone(~"example.com"),
    ?assertMatch([], erldns_zone_cache:get_records_by_name_and_type(NxName, Type)),
    ?assertMatch([#dns_rr{}], erldns_zone_cache:get_records_by_name_and_type(Labels, Type)),
    ?assertMatch([#dns_rr{}], erldns_zone_cache:get_records_by_name_and_type(Name, Type)),
    ?assertMatch([#dns_rr{}], erldns_zone_cache:get_records_by_name_and_type(Zone, Name, Type)),
    ?assertMatch([#dns_rr{}], erldns_zone_cache:get_records_by_name_and_type(Zone, Labels, Type)).

get_records_by_name_ent(_) ->
    Ent = dns_domain:to_lower(~"a2.a1.example.com"),
    Labels = dns_domain:split(dns_domain:to_lower(Ent)),
    Zone = erldns_zone_cache:lookup_zone(~"example.com"),
    ?assertMatch([#dns_rr{}, #dns_rr{}], erldns_zone_cache:get_records_by_name_ent(Zone, Ent)),
    ?assertMatch([#dns_rr{}, #dns_rr{}], erldns_zone_cache:get_records_by_name_ent(Zone, Labels)).

get_records_by_name_wildcard(_) ->
    Record = dns_domain:to_lower(~"a3.a2.a1.example.com"),
    Ent = dns_domain:to_lower(~"a2.a1.example.com"),
    Wild = dns_domain:to_lower(~"a.a-wild.example.com"),
    Labels = dns_domain:split(dns_domain:to_lower(Wild)),
    Zone = erldns_zone_cache:lookup_zone(~"example.com"),
    ?assertMatch([], erldns_zone_cache:get_records_by_name_wildcard(Zone, Ent)),
    ?assertMatch([], erldns_zone_cache:get_records_by_name_wildcard(Zone, Record)),
    ?assertMatch([#dns_rr{}], erldns_zone_cache:get_records_by_name_wildcard(Zone, Wild)),
    ?assertMatch([#dns_rr{}], erldns_zone_cache:get_records_by_name_wildcard(Zone, Labels)).

get_records_by_name_wildcard_strict(_) ->
    Record = dns_domain:to_lower(~"a3.a2.a1.example.com"),
    Ent = dns_domain:to_lower(~"a2.a1.example.com"),
    Wild = dns_domain:to_lower(~"a.a-wild.example.com"),
    Labels = dns_domain:split(dns_domain:to_lower(Wild)),
    Zone = erldns_zone_cache:lookup_zone(~"example.com"),
    ?assertMatch([#dns_rr{}], erldns_zone_cache:get_records_by_name_wildcard_strict(Zone, Ent)),
    ?assertMatch([#dns_rr{}], erldns_zone_cache:get_records_by_name_wildcard_strict(Zone, Record)),
    ?assertMatch([#dns_rr{}], erldns_zone_cache:get_records_by_name_wildcard_strict(Zone, Wild)),
    ?assertMatch([#dns_rr{}], erldns_zone_cache:get_records_by_name_wildcard_strict(Zone, Labels)).

zone_name_existence(_) ->
    #zone{} = Zone = erldns_zone_cache:lookup_zone(~"example.com"),
    NxName = dns_domain:to_lower(~"a2.a1.example.net"),
    ?assertEqual(nxdomain, erldns_zone_cache:zone_name_existence(Zone, NxName)),
    ?assertEqual(nxdomain, erldns_zone_cache:zone_name_existence(Zone, dns_domain:split(NxName))),
    Ent = dns_domain:to_lower(~"a2.a1.example.com"),
    ?assertEqual(ent, erldns_zone_cache:zone_name_existence(Zone, Ent)),
    ?assertEqual(ent, erldns_zone_cache:zone_name_existence(Zone, dns_domain:split(Ent))),
    Name = dns_domain:to_lower(~"a1.example.com"),
    ?assertEqual(exact, erldns_zone_cache:zone_name_existence(Zone, Name)),
    ?assertEqual(exact, erldns_zone_cache:zone_name_existence(Zone, dns_domain:split(Name))),
    Wild = dns_domain:to_lower(~"a.a-wild.example.com"),
    ?assertEqual(wildcard, erldns_zone_cache:zone_name_existence(Zone, Wild)),
    ?assertEqual(wildcard, erldns_zone_cache:zone_name_existence(Zone, dns_domain:split(Wild))).

%% RFC 4592: ENT (empty non-terminal) must block wildcard synthesis for names below it.
ent_blocks_wildcard_rfc4592(_) ->
    #zone{} = Zone = erldns_zone_cache:lookup_zone(~"example.com"),
    %% a2.a1.example.com is an ENT (has descendant a3). Wildcard at *.a1.example.com
    %% must not match names under a2 (e.g. sub.a2.a1.example.com) per RFC 4592 §2.2.2, §3.3.1.
    %% So a name that is below the ENT but has no exact/wildcard match should be nxdomain.
    NxBelowEnt = dns_domain:split(dns_domain:to_lower(~"sub.a2.a1.example.com")),
    ?assertEqual(nxdomain, erldns_zone_cache:zone_name_existence(Zone, NxBelowEnt)),
    ?assertEqual(false, erldns_zone_cache:is_record_name_in_zone(Zone, NxBelowEnt)),
    ?assertEqual(false, erldns_zone_cache:is_record_name_in_zone_strict(Zone, NxBelowEnt)).

%% get_records_by_name_resolved returns ent | nxdomain | {exact, Records} | {wildcard, Records}.
get_records_by_name_resolved(_) ->
    Zone = erldns_zone_cache:lookup_zone(~"example.com"),
    Nx = dns_domain:to_lower(~"a2.a1.example.net"),
    Ent = dns_domain:to_lower(~"a2.a1.example.com"),
    Exact = dns_domain:to_lower(~"a1.example.com"),
    Wild = dns_domain:to_lower(~"a.a-wild.example.com"),
    ?assertEqual(nxdomain, erldns_zone_cache:get_records_by_name_resolved(Zone, Nx)),
    ?assertEqual(ent, erldns_zone_cache:get_records_by_name_resolved(Zone, Ent)),
    ?assertMatch(
        {exact, [_ | _]},
        erldns_zone_cache:get_records_by_name_resolved(Zone, Exact)
    ),
    ?assertMatch(
        {wildcard, [_ | _]},
        erldns_zone_cache:get_records_by_name_resolved(Zone, Wild)
    ).

%% get_records_by_name_and_type_resolved: same outcomes with type in ETS patterns.
get_records_by_name_and_type_resolved(_) ->
    Zone = erldns_zone_cache:lookup_zone(~"example.com"),
    Nx = dns_domain:to_lower(~"a2.a1.example.net"),
    Ent = dns_domain:to_lower(~"a2.a1.example.com"),
    Exact = dns_domain:to_lower(~"a1.example.com"),
    Wild = dns_domain:to_lower(~"a.a-wild.example.com"),
    ?assertEqual(
        nxdomain,
        erldns_zone_cache:get_records_by_name_and_type_resolved(Zone, Nx, ?DNS_TYPE_A)
    ),
    ?assertEqual(
        ent,
        erldns_zone_cache:get_records_by_name_and_type_resolved(Zone, Ent, ?DNS_TYPE_A)
    ),
    ?assertMatch(
        {exact, [_ | _]},
        erldns_zone_cache:get_records_by_name_and_type_resolved(Zone, Exact, ?DNS_TYPE_A)
    ),
    ?assertMatch(
        {wildcard, [_ | _]},
        erldns_zone_cache:get_records_by_name_and_type_resolved(Zone, Wild, ?DNS_TYPE_A)
    ),
    %% Type not present at exact name returns {exact, []}
    ?assertEqual(
        {exact, []},
        erldns_zone_cache:get_records_by_name_and_type_resolved(Zone, Exact, ?DNS_TYPE_AAAA)
    ).

%% When climbing for wildcard, the parent path must be passed in zone order
%% (lists:reverse(ParentPathReversed)) so that ENT check and wildcard path are correct.
%% This test uses a 3-level path (baz.bar.foo) with wildcard only at *.foo
%% — recursion must use correct RecordLabels to find *.foo.
wildcard_deep_path_parent_record_labels(_) ->
    ZoneName = dns_domain:to_lower(~"wildcard_deep_parent.com"),
    SOA = #dns_rr{
        name = ZoneName,
        type = ?DNS_TYPE_SOA,
        ttl = 3600,
        data = #dns_rrdata_soa{
            mname = <<"ns1.", ZoneName/binary>>,
            rname = <<"admin.", ZoneName/binary>>,
            serial = 1,
            refresh = 3600,
            retry = 600,
            expire = 86400,
            minimum = 3600
        }
    },
    WildcardFoo = #dns_rr{
        name = <<"*.foo.", ZoneName/binary>>,
        type = ?DNS_TYPE_A,
        ttl = 120,
        data = #dns_rrdata_a{ip = {1, 1, 1, 1}}
    },
    Zone = erldns_zones:build_zone(ZoneName, <<>>, [SOA, WildcardFoo], []),
    ok = erldns_zone_cache:put_zone(Zone),
    #zone{} = ZoneLookup = erldns_zone_cache:lookup_zone(ZoneName),
    %% No bar.foo record; wildcard is only at *.foo. baz.bar.foo must match via *.foo.
    Query = dns_domain:to_lower(~"baz.bar.foo.wildcard_deep_parent.com"),
    ?assertEqual(wildcard, erldns_zone_cache:zone_name_existence(ZoneLookup, Query)),
    NxDomain = dns_domain:to_lower(~"baz.bar.wildcard_deep_parent.com"),
    ?assertEqual(nxdomain, erldns_zone_cache:zone_name_existence(ZoneLookup, NxDomain)),
    _ = erldns_zone_cache:delete_zone(ZoneName).

%% ENT at parent (bar.foo) must block wildcard *.foo for names under bar.foo (e.g. baz.bar.foo).
%% Requires correct RecordLabels when recursing so we detect bar.foo has data and block.
ent_blocks_wildcard_deep_path(_) ->
    ZoneName = dns_domain:to_lower(~"ent-blocks-wildcard.com"),
    SOA = #dns_rr{
        name = ZoneName,
        type = ?DNS_TYPE_SOA,
        ttl = 3600,
        data = #dns_rrdata_soa{
            mname = <<"ns1.", ZoneName/binary>>,
            rname = <<"admin.", ZoneName/binary>>,
            serial = 1,
            refresh = 3600,
            retry = 600,
            expire = 86400,
            minimum = 3600
        }
    },
    BarFoo = #dns_rr{
        name = <<"baz.bar.foo.", ZoneName/binary>>,
        type = ?DNS_TYPE_A,
        ttl = 120,
        data = #dns_rrdata_a{ip = {2, 2, 2, 2}}
    },
    WildcardFoo = #dns_rr{
        name = <<"*.foo.", ZoneName/binary>>,
        type = ?DNS_TYPE_A,
        ttl = 120,
        data = #dns_rrdata_a{ip = {1, 1, 1, 1}}
    },
    Zone = erldns_zones:build_zone(ZoneName, <<>>, [SOA, BarFoo, WildcardFoo], []),
    ok = erldns_zone_cache:put_zone(Zone),
    #zone{} = ZoneLookup = erldns_zone_cache:lookup_zone(ZoneName),
    %% gore.foo is not in baz.bar.foo (ENT), so *.foo can used per RFC 4592 to match.
    WildCard = dns_domain:to_lower(~"gore.foo.ent-blocks-wildcard.com"),
    ?assertEqual(wildcard, erldns_zone_cache:zone_name_existence(ZoneLookup, WildCard)),
    ?assertMatch([], erldns_zone_cache:get_records_by_name(ZoneLookup, WildCard)),
    ?assertMatch([_], erldns_zone_cache:get_records_by_name_wildcard(ZoneLookup, WildCard)),
    %% bar.foo is in baz.bar.foo (ENT), so *.foo must not be used to match as per RFC 4592.
    Ent = dns_domain:to_lower(~"bar.foo.ent-blocks-wildcard.com"),
    ?assertEqual(ent, erldns_zone_cache:zone_name_existence(ZoneLookup, Ent)),
    ?assertMatch(ent, erldns_zone_cache:get_records_by_name_resolved(ZoneLookup, Ent)),
    ?assertMatch([], erldns_zone_cache:get_records_by_name(ZoneLookup, Ent)),
    ?assertMatch([_], erldns_zone_cache:get_records_by_name_ent(ZoneLookup, Ent)),
    _ = erldns_zone_cache:delete_zone(ZoneName).

%% RFC 4592: An exact existing parent node (not only ENT) must block wildcard synthesis.
%% If bar.foo.example exists (has its own RRs) and *.foo.example exists, a query for
%% baz.bar.foo.example must yield NXDOMAIN — closest encloser is bar.foo.example,
%% source of synthesis would be *.bar.foo.example (absent), so no wildcard from *.foo.
exact_parent_blocks_wildcard_rfc4592(_) ->
    ZoneName = dns_domain:to_lower(~"exact-parent-blocks-wildcard.com"),
    ZoneLabels = dns_domain:split(ZoneName),
    SOA = #dns_rr{
        name = ZoneName,
        type = ?DNS_TYPE_SOA,
        ttl = 3600,
        data = #dns_rrdata_soa{
            mname = <<"ns1.", ZoneName/binary>>,
            rname = <<"admin.", ZoneName/binary>>,
            serial = 1,
            refresh = 3600,
            retry = 600,
            expire = 86400,
            minimum = 3600
        }
    },
    BarFoo = #dns_rr{
        name = <<"bar.foo.", ZoneName/binary>>,
        type = ?DNS_TYPE_A,
        ttl = 1,
        data = #dns_rrdata_a{ip = {1, 1, 1, 1}}
    },
    WildcardFoo = #dns_rr{
        name = <<"*.foo.", ZoneName/binary>>,
        type = ?DNS_TYPE_A,
        ttl = 2,
        data = #dns_rrdata_a{ip = {2, 2, 2, 2}}
    },
    Zone = erldns_zones:build_zone(ZoneName, <<>>, [SOA, BarFoo, WildcardFoo], []),
    ok = erldns_zone_cache:put_zone(Zone),
    #zone{} = ZoneLookup = erldns_zone_cache:lookup_zone(ZoneName),
    Exact = dns_domain:join([~"bar", ~"foo" | ZoneLabels]),
    ?assertEqual(exact, erldns_zone_cache:zone_name_existence(ZoneLookup, Exact)),
    ?assertMatch(
        {exact, [#dns_rr{ttl = 1}]},
        erldns_zone_cache:get_records_by_name_resolved(ZoneLookup, Exact)
    ),
    Wildcard = dns_domain:join([~"bob", ~"foo" | ZoneLabels]),
    ?assertEqual(wildcard, erldns_zone_cache:zone_name_existence(ZoneLookup, Wildcard)),
    ?assertMatch(
        {wildcard, [#dns_rr{ttl = 2}]},
        erldns_zone_cache:get_records_by_name_resolved(ZoneLookup, Wildcard)
    ),
    %% bar.foo exists as exact node (no descendants). baz.bar.foo does not exist.
    %% Closest encloser for baz.bar.foo is bar.foo; source of synthesis would be *.bar.foo (absent).
    %% Must not use *.foo — must be NXDOMAIN per RFC 4592 §3.3.1.
    NxDomain = dns_domain:join([~"baz", ~"bar", ~"foo" | ZoneLabels]),
    ?assertEqual(nxdomain, erldns_zone_cache:zone_name_existence(ZoneLookup, NxDomain)),
    ?assertMatch(nxdomain, erldns_zone_cache:get_records_by_name_resolved(ZoneLookup, NxDomain)),
    Ent = dns_domain:join([~"foo" | ZoneLabels]),
    ?assertEqual(ent, erldns_zone_cache:zone_name_existence(ZoneLookup, Ent)),
    ?assertMatch(ent, erldns_zone_cache:get_records_by_name_resolved(ZoneLookup, Ent)),
    _ = erldns_zone_cache:delete_zone(ZoneName).

get_authoritative_zone(_) ->
    NxName = dns_domain:to_lower(~"example.net"),
    Labels = dns_domain:split(dns_domain:to_lower(~"a.a-wild.example.com")),
    Name = dns_domain:to_lower(~"n4.n3.n2.n1.example.com"),
    ?assertMatch(zone_not_found, erldns_zone_cache:get_authoritative_zone(NxName)),
    ?assertMatch(#zone{}, erldns_zone_cache:get_authoritative_zone(Labels)),
    ?assertMatch(#zone{}, erldns_zone_cache:get_authoritative_zone(Name)).

get_delegations(_) ->
    NxName = dns_domain:to_lower(~"none.example.net"),
    Labels = dns_domain:split(dns_domain:to_lower(~"delegation.example.com")),
    Name = dns_domain:to_lower(~"delegation.example.com"),
    ?assertMatch([], erldns_zone_cache:get_delegations(NxName)),
    ?assertMatch([#dns_rr{}], erldns_zone_cache:get_delegations(Labels)),
    ?assertMatch([#dns_rr{}], erldns_zone_cache:get_delegations(Name)).

is_in_any_zone(_) ->
    NxName = dns_domain:to_lower(~"nxname.a1.example.net"),
    Name = dns_domain:to_lower(~"a1.example.com"),
    Labels = dns_domain:split(dns_domain:to_lower(Name)),
    ?assertMatch(false, erldns_zone_cache:is_in_any_zone(NxName)),
    ?assertMatch(true, erldns_zone_cache:is_in_any_zone(Name)),
    ?assertMatch(true, erldns_zone_cache:is_in_any_zone(Labels)).

is_name_in_zone(_) ->
    NxName = dns_domain:to_lower(~"a2.a1.example.net"),
    Ent = dns_domain:to_lower(~"a2.a1.example.com"),
    Name = dns_domain:to_lower(~"a3.a2.a1.example.com"),
    Wild = dns_domain:to_lower(~"a.a-wild.example.com"),
    Labels = dns_domain:split(dns_domain:to_lower(Name)),
    Zone = erldns_zone_cache:lookup_zone(~"example.com"),
    ?assertMatch(false, erldns_zone_cache:is_name_in_zone(Zone, NxName)),
    ?assertMatch(false, erldns_zone_cache:is_name_in_zone(Zone, Ent)),
    ?assertMatch(false, erldns_zone_cache:is_name_in_zone(Zone, Wild)),
    ?assertMatch(true, erldns_zone_cache:is_name_in_zone(Zone, Name)),
    ?assertMatch(true, erldns_zone_cache:is_name_in_zone(Zone, Labels)).

is_record_name_in_zone(_) ->
    NxName = dns_domain:to_lower(~"a2.a1.example.net"),
    Ent = dns_domain:to_lower(~"a2.a1.example.com"),
    Name = dns_domain:to_lower(~"a1.example.com"),
    Wild = dns_domain:to_lower(~"a.a-wild.example.com"),
    Labels = dns_domain:split(dns_domain:to_lower(Name)),
    Zone = erldns_zone_cache:lookup_zone(~"example.com"),
    ?assertMatch(false, erldns_zone_cache:is_record_name_in_zone(Zone, NxName)),
    ?assertMatch(false, erldns_zone_cache:is_record_name_in_zone(Zone, Ent)),
    ?assertMatch(true, erldns_zone_cache:is_record_name_in_zone(Zone, Wild)),
    ?assertMatch(true, erldns_zone_cache:is_record_name_in_zone(Zone, Name)),
    ?assertMatch(true, erldns_zone_cache:is_record_name_in_zone(Zone, Labels)).

is_record_name_in_zone_strict(_) ->
    NxName = dns_domain:to_lower(~"a2.a1.example.net"),
    Ent = dns_domain:to_lower(~"a2.a1.example.com"),
    Name = dns_domain:to_lower(~"a1.example.com"),
    Labels = dns_domain:split(dns_domain:to_lower(Name)),
    Zone = erldns_zone_cache:lookup_zone(~"example.com"),
    ?assertMatch(false, erldns_zone_cache:is_record_name_in_zone_strict(Zone, NxName)),
    ?assertMatch(true, erldns_zone_cache:is_record_name_in_zone_strict(Zone, Ent)),
    ?assertMatch(true, erldns_zone_cache:is_record_name_in_zone_strict(Zone, Name)),
    ?assertMatch(true, erldns_zone_cache:is_record_name_in_zone_strict(Zone, Labels)).

put_zone(_) ->
    ZoneName = dns_domain:to_lower(~"a1.put_zone.com"),
    RR = #dns_rr{
        data = #dns_rrdata_a{ip = {5, 5, 5, 5}},
        name = ~"a1.put_zone.com",
        ttl = 5,
        type = ?DNS_TYPE_A
    },
    SOA = #dns_rr{
        name = ZoneName,
        type = ?DNS_TYPE_SOA,
        data =
            #dns_rrdata_soa{
                mname = ~"ns1.put_zone.com",
                rname = ~"admin.put_zone.com",
                serial = 12345,
                refresh = 555,
                retry = 666,
                expire = 777,
                minimum = 888
            },
        ttl = 3600
    },
    Z = erldns_zones:build_zone(ZoneName, ~"", [SOA, RR], []),
    ?assertMatch(ok, erldns_zone_cache:put_zone(Z)),
    ?assertMatch(#zone{}, erldns_zone_cache:get_authoritative_zone(~"a1.put_zone.com")),
    ?assertMatch(ok, erldns_zone_cache:put_zone({~"a2.put_zone.com", ~"", []})),
    ?assertMatch(not_authoritative, erldns_zone_cache:get_authoritative_zone(~"a2.put_zone.com")),
    ?assertMatch(ok, erldns_zone_cache:put_zone({~"a3.put_zone.com", ~"", [], []})),
    ?assertMatch(not_authoritative, erldns_zone_cache:get_authoritative_zone(~"a3.put_zone.com")).

put_zone_rrset(_) ->
    ZoneNameNet = dns_domain:to_lower(~"example.net"),
    ZoneNet = erldns_zones:build_zone(ZoneNameNet, ~"irrelevantDigest", [], []),
    ?assertMatch(zone_not_found, erldns_zone_cache:put_zone_rrset(ZoneNet, ~"a.example.net", 5, 1)),
    ZoneName = dns_domain:to_lower(~"example.com"),
    ZoneLabels = dns_domain:split(ZoneName),
    ZoneBase = erldns_zone_cache:get_authoritative_zone(ZoneLabels),
    Record = #dns_rr{
        data = #dns_rrdata_cname{dname = ~"google.com"},
        name = ~"cname.example.com",
        ttl = 5,
        type = ?DNS_TYPE_CNAME
    },
    Zone = erldns_zones:build_zone(ZoneName, ~"irrelevantDigest", [Record], []),
    ?assertMatch(
        ok,
        erldns_zone_cache:put_zone_rrset(
            {ZoneName, ~"irrelevantDigest", [Record], []}, ~"cname.example.com", ?DNS_TYPE_CNAME, 1
        )
    ),
    ?assertMatch(
        ok,
        erldns_zone_cache:put_zone_rrset(
            {ZoneName, ~"irrelevantDigest", [Record]}, ~"cname.example.com", ?DNS_TYPE_CNAME, 1
        )
    ),
    ?assertMatch(ok, erldns_zone_cache:put_zone_rrset(Zone, ~"cname.example.com", 5, 1)),
    ZoneModified = erldns_zone_cache:get_authoritative_zone(ZoneLabels),
    % There should be no change in record count
    ?assertEqual(ZoneBase#zone.record_count, ZoneModified#zone.record_count).

put_zone_rrset_fetch_soa_match(_) ->
    ZoneName = dns_domain:to_lower(~"put_zone_rrset_fetch_soa_match.com"),
    SoaData = #dns_rrdata_soa{
        mname = ~"ns1.put_zone_rrset_fetch_soa_match.com",
        rname = ~"admin.put_zone_rrset_fetch_soa_match.com",
        serial = 12345,
        refresh = 555,
        retry = 666,
        expire = 777,
        minimum = 888
    },
    SOA = #dns_rr{
        name = ZoneName,
        type = ?DNS_TYPE_SOA,
        data = SoaData,
        ttl = 3600
    },
    Z = erldns_zones:build_zone(ZoneName, ~"Digest-01", [SOA], []),
    ?assertMatch(ok, erldns_zone_cache:put_zone(Z)),
    ZoneBase = erldns_zone_cache:get_authoritative_zone(ZoneName),
    SoaRecordsInCache = erldns_zone_cache:get_records_by_name_and_type(ZoneName, ?DNS_TYPE_SOA),
    ?assertMatch(SoaRecordsInCache, ZoneBase#zone.authority),
    NewSoa = SOA#dns_rr{data = SoaData#dns_rrdata_soa{serial = 12346}},
    ?assertMatch(
        ok,
        erldns_zone_cache:put_zone_rrset(
            {ZoneName, ~"Digest-02", [NewSoa], []},
            ~"put_zone_rrset_fetch_soa_match.com",
            ?DNS_TYPE_SOA,
            1
        )
    ),
    ZoneModified = erldns_zone_cache:get_authoritative_zone(ZoneName),
    NewSoaRecordsInCache = erldns_zone_cache:get_records_by_name_and_type(ZoneName, ?DNS_TYPE_SOA),
    Comment = #{soa_in_zone => ZoneModified#zone.authority, soa_in_cache => NewSoaRecordsInCache},
    ?assertMatch(NewSoaRecordsInCache, ZoneModified#zone.authority, Comment).

put_zone_rrset_records_count_with_existing_rrset(_) ->
    ZoneName = dns_domain:to_lower(~"example.com"),
    ZoneLabels = dns_domain:split(ZoneName),
    ZoneBase = erldns_zone_cache:get_authoritative_zone(ZoneLabels),
    erldns_zone_cache:put_zone_rrset(
        {ZoneName, ~"irrelevantDigest",
            [
                #dns_rr{
                    data = #dns_rrdata_cname{dname = ~"google.com"},
                    name = ~"cname.example.com",
                    ttl = 5,
                    type = ?DNS_TYPE_CNAME
                }
            ],
            []},
        ~"cname.example.com",
        ?DNS_TYPE_CNAME,
        1
    ),
    ZoneModified = erldns_zone_cache:get_authoritative_zone(ZoneLabels),
    % There should be no change in record count
    ?assertEqual(ZoneBase#zone.record_count, ZoneModified#zone.record_count).

put_zone_rrset_records_count_with_new_rrset(_) ->
    ZoneName = dns_domain:to_lower(~"example.com"),
    ZoneLabels = dns_domain:split(ZoneName),
    ZoneBase = erldns_zone_cache:get_authoritative_zone(ZoneLabels),
    erldns_zone_cache:put_zone_rrset(
        {ZoneName, ~"irrelevantDigest",
            [
                #dns_rr{
                    data = #dns_rrdata_a{ip = {5, 5, 5, 5}},
                    name = ~"put_zone_rrset_records_count_with_new_rrset.example.com",
                    ttl = 5,
                    type = ?DNS_TYPE_A
                }
            ],
            []},
        ~"put_zone_rrset_records_count_with_new_rrset.example.com",
        ?DNS_TYPE_A,
        1
    ),
    ZoneModified = erldns_zone_cache:get_authoritative_zone(ZoneLabels),
    % New RRSet is being added with one record we should see an increase by 1
    ?assertEqual(ZoneBase#zone.record_count + 1, ZoneModified#zone.record_count).

put_zone_rrset_records_count_matches_cache(_) ->
    ZoneName = dns_domain:to_lower(~"example.com"),
    ZoneLabels = dns_domain:split(ZoneName),
    erldns_zone_cache:put_zone_rrset(
        {ZoneName, ~"irrelevantDigest",
            [
                #dns_rr{
                    data = #dns_rrdata_a{ip = {5, 5, 5, 5}},
                    name = ~"put_zone_rrset_records_count_matches_cache.example.com",
                    ttl = 5,
                    type = ?DNS_TYPE_A
                }
            ],
            []},
        ~"put_zone_rrset_records_count_matches_cache.example.com",
        ?DNS_TYPE_A,
        1
    ),
    ZoneModified = erldns_zone_cache:get_authoritative_zone(ZoneLabels),
    % New RRSet is being added with one record we should see an increase by 1
    ?assertEqual(
        length(erldns_zone_cache:get_zone_records(ZoneName)), ZoneModified#zone.record_count
    ).

put_zone_rrset_records_count_with_dnssec_zone_and_new_rrset(_) ->
    ZoneName = dns_domain:to_lower(~"example-dnssec.com"),
    ZoneLabels = dns_domain:split(ZoneName),
    Zone = erldns_zone_cache:get_authoritative_zone(ZoneLabels),
    erldns_zone_cache:put_zone_rrset(
        {ZoneName, ~"irrelevantDigest",
            [
                #dns_rr{
                    data = #dns_rrdata_cname{dname = ~"google.com"},
                    name = ~"cname.example-dnssec.com",
                    ttl = 60,
                    type = ?DNS_TYPE_CNAME
                }
            ],
            []},
        ~"cname.example-dnssec.com",
        ?DNS_TYPE_CNAME,
        1
    ),
    ZoneModified = erldns_zone_cache:get_authoritative_zone(ZoneLabels),
    % New RRSet entry for the CNAME + 1 RRSig record
    ?assertEqual(Zone#zone.record_count + 2, ZoneModified#zone.record_count).

put_zone_rrset_after_soa_delete(_) ->
    % This testcase simulates a situation when the zone needs to be updated even without the SOA
    % record present. This may happen for example during an Inbound AXFR.
    % Create a zone without SOA to simulate a deletion of SOA record
    ZoneName = dns_domain:to_lower(~"put_zone_rrset_after_soa_delete.com"),
    TxtData = #dns_rrdata_txt{
        txt = "put_zone_rrset_after_soa_delete zone without SOA"
    },
    TXT = #dns_rr{
        name = ZoneName,
        type = ?DNS_TYPE_TXT,
        data = TxtData,
        ttl = 3600
    },
    Z = erldns_zones:build_zone(ZoneName, ~"Digest-01", [TXT], []),
    ?assertMatch(ok, erldns_zone_cache:put_zone(Z)),
    ZoneBase = erldns_zone_cache:lookup_zone(ZoneName),
    % No SOA
    ?assertMatch([], erldns_zone_cache:get_records_by_name_and_type(ZoneName, ?DNS_TYPE_SOA)),
    ?assertMatch([], ZoneBase#zone.authority),
    ?assertMatch(~"Digest-01", ZoneBase#zone.version),
    % TXT is saved
    TxtRecordsInCache = erldns_zone_cache:get_records_by_name_and_type(ZoneName, ?DNS_TYPE_TXT),
    ?assertMatch(TxtRecordsInCache, [TXT]),
    % Check that the zone can be updated, even without a SOA record
    NewTXT = TXT#dns_rr{
        data = #dns_rrdata_txt{
            txt = "put_zone_rrset_after_soa_delete update for a zone without SOA"
        }
    },
    ?assertMatch(
        ok,
        erldns_zone_cache:put_zone_rrset(
            {ZoneName, ~"Digest-02", [NewTXT], []},
            ~"put_zone_rrset_after_soa_delete.com",
            ?DNS_TYPE_TXT,
            1
        )
    ),
    % Still no SOA in cache
    ?assertMatch([], erldns_zone_cache:get_records_by_name_and_type(ZoneName, ?DNS_TYPE_SOA)),
    ZoneModified = erldns_zone_cache:lookup_zone(ZoneName),
    ?assertMatch([], ZoneModified#zone.authority),
    % But the digest is updated, and TXT record as well
    ?assertMatch(~"Digest-02", ZoneModified#zone.version),
    NewTXTRecordsInCache = erldns_zone_cache:get_records_by_name_and_type(ZoneName, ?DNS_TYPE_TXT),
    ?assertMatch(NewTXTRecordsInCache, [NewTXT]).

delete_zone_rrset_records_count_width_existing_rrset(_) ->
    ZoneName = dns_domain:to_lower(~"example.com"),
    ZoneLabels = dns_domain:split(ZoneName),
    ZoneBase = erldns_zone_cache:get_authoritative_zone(ZoneLabels),
    erldns_zone_cache:delete_zone_rrset(
        ZoneName,
        ~"irrelevantDigest",
        dns_domain:to_lower(~"cname.example.com"),
        ?DNS_TYPE_CNAME,
        1
    ),
    ZoneModified = erldns_zone_cache:get_authoritative_zone(ZoneLabels),
    % Deletes a CNAME RRSet with one record
    ?assertEqual(ZoneBase#zone.record_count - 1, ZoneModified#zone.record_count).

delete_zone_rrset_records_count_width_dnssec_zone_and_existing_rrset(_) ->
    ZoneName = dns_domain:to_lower(~"example-dnssec.com"),
    ZoneLabels = dns_domain:split(ZoneName),
    ZoneBase = erldns_zone_cache:get_authoritative_zone(ZoneLabels),
    erldns_zone_cache:delete_zone_rrset(
        ZoneName,
        ~"irrelevantDigest",
        dns_domain:to_lower(~"cname2.example-dnssec.com"),
        ?DNS_TYPE_CNAME,
        2
    ),
    ZoneModified = erldns_zone_cache:get_authoritative_zone(ZoneLabels),
    % Deletes a CNAME RRSet with one record + RRSig
    ?assertEqual(ZoneBase#zone.record_count - 2, ZoneModified#zone.record_count).

delete_zone_rrset_records_count_matches_cache(_) ->
    ZoneName = dns_domain:to_lower(~"example-dnssec.com"),
    ZoneLabels = dns_domain:split(ZoneName),
    erldns_zone_cache:delete_zone_rrset(
        ZoneName,
        ~"irrelevantDigest",
        dns_domain:to_lower(~"cname2.example-dnssec.com"),
        ?DNS_TYPE_CNAME,
        2
    ),
    ZoneModified = erldns_zone_cache:get_authoritative_zone(ZoneLabels),
    % Deletes a CNAME RRSet with one record + RRSig
    ?assertEqual(
        length(erldns_zone_cache:get_zone_records(ZoneName)), ZoneModified#zone.record_count
    ).

delete_zone_rrset_records_count_underflow(_) ->
    ZoneName = dns_domain:to_lower(~"example-dnssec.com"),
    ZoneLabels = dns_domain:split(ZoneName),
    ZoneBase = erldns_zone_cache:get_authoritative_zone(ZoneLabels),
    erldns_zone_cache:delete_zone_rrset(
        ZoneName,
        ~"irrelevantDigest",
        dns_domain:to_lower(~"cname2.example-dnssec.com"),
        ?DNS_TYPE_CNAME,
        1
    ),
    ZoneModified = erldns_zone_cache:get_authoritative_zone(ZoneLabels),
    % Deletes a CNAME RRSet with one record
    ?assertEqual(ZoneBase#zone.record_count, ZoneModified#zone.record_count).

delete_zone_rrset_records_zone_not_found(_) ->
    ZoneName = dns_domain:to_lower(~"example-dnssec.net"),
    Ret = erldns_zone_cache:delete_zone_rrset(
        ZoneName,
        ~"irrelevantDigest",
        dns_domain:to_lower(~"cname2.example-dnssec.com"),
        ?DNS_TYPE_CNAME,
        1
    ),
    ?assertEqual(zone_not_found, Ret).

%% Sync counter table uses normalized labels as keys so "example.com" and "example.com."
%% refer to the same entry (no confusion between relative and FQDN form).
rrset_sync_counter_dname_and_trailing_dot_same_key(_) ->
    ZoneName = dns_domain:to_lower(~"example.com"),
    ZoneLabels = dns_domain:split(ZoneName),
    RRFqdnNoDot = ~"sync-dot-test.example.com",
    Counter = 100,
    Record = #dns_rr{
        data = #dns_rrdata_a{ip = {10, 10, 10, 10}},
        name = RRFqdnNoDot,
        ttl = 300,
        type = ?DNS_TYPE_A
    },
    ok = erldns_zone_cache:put_zone_rrset(
        {ZoneName, ~"digest", [Record], []},
        RRFqdnNoDot,
        ?DNS_TYPE_A,
        Counter
    ),
    %% Same counter must be returned whether zone/RRFqdn are given with or without trailing dot
    ?assertEqual(
        Counter,
        erldns_zone_cache:get_rrset_sync_counter(~"example.com", RRFqdnNoDot, ?DNS_TYPE_A),
        "no dots"
    ),
    ?assertEqual(
        Counter,
        erldns_zone_cache:get_rrset_sync_counter(
            ~"example.com.", ~"sync-dot-test.example.com.", ?DNS_TYPE_A
        ),
        "with trailing dots"
    ),
    ?assertEqual(
        Counter,
        erldns_zone_cache:get_rrset_sync_counter(~"example.com.", RRFqdnNoDot, ?DNS_TYPE_A),
        "zone with dot, rrset without"
    ),
    ?assertEqual(
        Counter,
        erldns_zone_cache:get_rrset_sync_counter(
            ~"example.com", ~"sync-dot-test.example.com.", ?DNS_TYPE_A
        ),
        "zone without dot, rrset with dot"
    ),
    ?assertEqual(
        Counter,
        erldns_zone_cache:get_rrset_sync_counter(
            ZoneLabels, dns_domain:split(RRFqdnNoDot), ?DNS_TYPE_A
        ),
        "labels form"
    ).

delete_zone_cleans_sync_counters(_) ->
    ZoneName = unique_name(delete_zone_sync),
    ZoneLabels = dns_domain:split(ZoneName),
    RRFqdn = dns_domain:join([~"www", ZoneName]),
    SOA = #dns_rr{
        name = ZoneName,
        type = ?DNS_TYPE_SOA,
        data = #dns_rrdata_soa{
            mname = dns_domain:join([~"ns1", ZoneName]),
            rname = dns_domain:join([~"admin", ZoneName]),
            serial = 1,
            refresh = 1,
            retry = 1,
            expire = 1,
            minimum = 1
        },
        ttl = 3600
    },
    Record = #dns_rr{
        name = RRFqdn,
        type = ?DNS_TYPE_A,
        ttl = 300,
        data = #dns_rrdata_a{ip = {1, 2, 3, 4}}
    },
    ok = erldns_zone_cache:put_zone({ZoneName, ~"v1", [SOA, Record]}),
    %% Create a sync counter via put_zone_rrset
    ok = erldns_zone_cache:put_zone_rrset({ZoneName, ~"v2", [Record]}, RRFqdn, ?DNS_TYPE_A, 42),
    ?assertEqual(
        42,
        erldns_zone_cache:get_rrset_sync_counter(ZoneLabels, dns_domain:split(RRFqdn), ?DNS_TYPE_A),
        "counter should exist before delete"
    ),
    %% Delete the zone
    erldns_zone_cache:delete_zone(ZoneLabels),
    %% Counter must be gone (default 0)
    ?assertEqual(
        0,
        erldns_zone_cache:get_rrset_sync_counter(ZoneLabels, dns_domain:split(RRFqdn), ?DNS_TYPE_A),
        "counter should be cleaned up after zone deletion"
    ).

%% Deleting a zone spares a zone below it, and one whose name starts with its own.
delete_zone_keeps_other_zones_sync_counters(_) ->
    ZoneName = unique_name(delete_zone_sync_others),
    Zones = [ZoneName, <<"sub.", ZoneName/binary>>, <<ZoneName/binary, "au.">>],
    [
        ok = erldns_zone_cache:put_rrset_sync_counter(Zone, <<"www.", Zone/binary>>, ?DNS_TYPE_A, 7)
     || Zone <- Zones
    ],
    erldns_zone_cache:delete_zone(dns_domain:split(ZoneName)),
    ?assertEqual([0, 7, 7], [rrset_sync_counter(Zone, <<"www.", Zone/binary>>) || Zone <- Zones]).

%% A reload carries no counters, so the ones already applied keep guarding the zone against older
%% updates that arrive after it. Only deleting the zone forgets them.
put_zone_keeps_sync_counters(_) ->
    ZoneName = unique_name(put_zone_sync),
    ZoneLabels = dns_domain:split(ZoneName),
    RRFqdn = <<"www.", ZoneName/binary>>,
    Record = a_rr(RRFqdn, {1, 2, 3, 4}),
    ok = erldns_zone_cache:put_zone({ZoneName, ~"v1", [soa_rr(ZoneName), Record]}),
    ok = erldns_zone_cache:put_zone_rrset({ZoneName, ~"v2", [Record]}, RRFqdn, ?DNS_TYPE_A, 99),
    ok = erldns_zone_cache:put_zone({ZoneName, ~"v3", [soa_rr(ZoneName)]}),
    ?assertEqual(
        99,
        erldns_zone_cache:get_rrset_sync_counter(ZoneLabels, dns_domain:split(RRFqdn), ?DNS_TYPE_A)
    ).

%% RRSet changes keep a zone's opts, replacing the zone replaces them.
rrset_changes_keep_zone_opts(_) ->
    ZoneName = unique_name(zone_opts),
    RRFqdn = <<"www.", ZoneName/binary>>,
    Record = a_rr(RRFqdn, {1, 2, 3, 4}),
    Zone = erldns_zones:build_zone(ZoneName, ~"v1", [soa_rr(ZoneName)], []),
    ok = erldns_zone_cache:put_zone(Zone#zone{opts = #{setting => on}}),
    ok = erldns_zone_cache:put_zone_rrset({ZoneName, ~"v2", [Record]}, RRFqdn, ?DNS_TYPE_A, 1),
    Put = erldns_zone_cache:lookup_zone(ZoneName),
    ?assertEqual({~"v2", #{setting => on}}, {Put#zone.version, Put#zone.opts}),
    ok = erldns_zone_cache:delete_zone_rrset(ZoneName, ~"v3", RRFqdn, ?DNS_TYPE_A, 2),
    Deleted = erldns_zone_cache:lookup_zone(ZoneName),
    ?assertEqual({~"v3", #{setting => on}}, {Deleted#zone.version, Deleted#zone.opts}),
    ok = erldns_zone_cache:put_zone({ZoneName, ~"v4", [soa_rr(ZoneName)]}),
    Replaced = erldns_zone_cache:lookup_zone(ZoneName),
    ?assertEqual(#{}, Replaced#zone.opts).

%% Lowered, the counter no longer declines a deletion it would have before, and the records are
%% left as they were until one comes.
put_rrset_sync_counter_lowers_it(_) ->
    {ZoneName, RRFqdn} = zone_with_counted_rrset(put_counter_lower, 99),
    Records = erldns_zone_cache:get_records_by_name_and_type(RRFqdn, ?DNS_TYPE_A),
    ?assertEqual(ok, erldns_zone_cache:put_rrset_sync_counter(ZoneName, RRFqdn, ?DNS_TYPE_A, 3)),
    ?assertEqual(3, rrset_sync_counter(ZoneName, RRFqdn)),
    ?assertEqual(Records, erldns_zone_cache:get_records_by_name_and_type(RRFqdn, ?DNS_TYPE_A)),
    ok = erldns_zone_cache:delete_zone_rrset(ZoneName, ~"v1", RRFqdn, ?DNS_TYPE_A, 4),
    ?assertEqual([], erldns_zone_cache:get_records_by_name_and_type(RRFqdn, ?DNS_TYPE_A)),
    ?assertEqual(4, rrset_sync_counter(ZoneName, RRFqdn)).

put_rrset_sync_counter_same_key_however_spelled(_) ->
    {ZoneName, RRFqdn} = zone_with_counted_rrset(put_counter_spelling, 99),
    Upper = string:uppercase(RRFqdn),
    ok = erldns_zone_cache:put_rrset_sync_counter(
        string:uppercase(ZoneName), Upper, ?DNS_TYPE_A, 3
    ),
    ?assertEqual(3, rrset_sync_counter(ZoneName, RRFqdn)),
    ZoneLabels = dns_domain:split(ZoneName),
    RRFqdnLabels = dns_domain:split(RRFqdn),
    ok = erldns_zone_cache:put_rrset_sync_counter(ZoneLabels, RRFqdnLabels, ?DNS_TYPE_A, 2),
    ?assertEqual(2, rrset_sync_counter(ZoneName, RRFqdn)).

%% Readers resolve names that every version of a zone holds while the zone is replaced over and
%% over, and must never find one missing.
put_zone_never_hides_names_it_keeps(_) ->
    ZoneName = unique_name(atomic_put),
    Names = [<<(integer_to_binary(N))/binary, ".", ZoneName/binary>> || N <- lists:seq(1, 20000)],
    Version = fun(Ip) -> [soa_rr(ZoneName) | [a_rr(Name, Ip) || Name <- Names]] end,
    ok = erldns_zone_cache:put_zone({ZoneName, ~"v1", Version({192, 0, 2, 1})}),
    Sample = [lists:nth(N, Names) || N <- [1, 5000, 10000, 15000, 20000]],
    Stop = atomics:new(1, []),
    Parent = self(),
    Readers = [
        spawn_link(fun() -> Parent ! {self(), read_until_stopped(ZoneName, Sample, Stop, 0, 0)} end)
     || _ <- lists:seq(1, 4)
    ],
    [
        ok = erldns_zone_cache:put_zone({ZoneName, integer_to_binary(V), Version({192, 0, 2, V})})
     || V <- lists:seq(2, 6)
    ],
    atomics:put(Stop, 1, 1),
    Results = [
        receive
            {Reader, Result} -> Result
        end
     || Reader <- Readers
    ],
    ?assert(lists:all(fun({Reads, _}) -> Reads > 0 end, Results)),
    ?assertEqual([0, 0, 0, 0], [Missing || {_, Missing} <- Results]).

read_until_stopped(ZoneName, Names, Stop, Reads, Missing) ->
    case atomics:get(Stop, 1) of
        1 ->
            {Reads, Missing};
        0 ->
            Zone = erldns_zone_cache:get_authoritative_zone(dns_domain:split(ZoneName)),
            Found = [resolve_a(Zone, Name) || Name <- Names],
            Gone = length([nxdomain || nxdomain <- Found]),
            read_until_stopped(ZoneName, Names, Stop, Reads + length(Names), Missing + Gone)
    end.

%% A staged zone is reachable only through its own header until it is committed, and what is
%% staged onto it in between goes live with it. A header read before the commit keeps reading
%% the version it was read at.
generations_rise_per_zone_and_spread_zones(_) ->
    Staged = [
        erldns_zone_cache:stage_zone({Name, ~"v1", [soa_rr(Name)]})
     || Name <- [~"gens-one.test", ~"gens-one.test", ~"gens-two.test"]
    ],
    [One, OneAgain, Two] = Gens = [Gen || #zone{gen = Gen} <- Staged],
    ?assert(One < OneAgain),
    ?assertEqual(One bsr 39, OneAgain bsr 39),
    ?assertNotEqual(One bsr 39, Two bsr 39),
    ?assertEqual([0, 0, 0], [erts_debug:flat_size(Gen) || Gen <- Gens]),
    lists:foreach(fun erldns_zone_cache:discard_zone/1, Staged).

staged_zone_goes_live_on_commit(_) ->
    ZoneName = unique_name(staged),
    Www = <<"www.", ZoneName/binary>>,
    Mail = <<"mail.", ZoneName/binary>>,
    ok = erldns_zone_cache:put_zone(
        {ZoneName, ~"v1", [soa_rr(ZoneName), a_rr(Www, {192, 0, 2, 1})]}
    ),
    Staged0 = erldns_zone_cache:stage_zone(
        {ZoneName, ~"v2", [soa_rr(ZoneName), a_rr(Www, {192, 0, 2, 2})]}
    ),
    Staged1 = erldns_zone_cache:stage_zone_rrset(
        Staged0, Mail, ?DNS_TYPE_A, [a_rr(Mail, {192, 0, 2, 3})]
    ),
    Staged = erldns_zone_cache:stage_zone_rrset_deletion(Staged1, Www, ?DNS_TYPE_A),
    ?assertEqual(2, Staged#zone.record_count),
    Live = erldns_zone_cache:lookup_zone(ZoneName),
    ?assertEqual(~"v1", Live#zone.version),
    ?assertMatch(
        {exact, [#dns_rr{data = #dns_rrdata_a{ip = {192, 0, 2, 1}}}]}, resolve_a(Live, Www)
    ),
    ?assertEqual(nxdomain, resolve_a(Live, Mail)),
    ok = erldns_zone_cache:commit_zone(Staged),
    Committed = erldns_zone_cache:lookup_zone(ZoneName),
    ?assertEqual(~"v2", Committed#zone.version),
    ?assertEqual(nxdomain, resolve_a(Committed, Www)),
    ?assertMatch(
        {exact, [#dns_rr{data = #dns_rrdata_a{ip = {192, 0, 2, 3}}}]}, resolve_a(Committed, Mail)
    ),
    ?assertMatch(
        {exact, [#dns_rr{data = #dns_rrdata_a{ip = {192, 0, 2, 1}}}]}, resolve_a(Live, Www)
    ).

%% A staged zone that will not go live is dropped; dropping one that went live already is a no-op,
%% since its records are the ones being served.
discard_zone_spares_a_published_zone(_) ->
    ZoneName = unique_name(discard),
    Www = <<"www.", ZoneName/binary>>,
    ok = erldns_zone_cache:put_zone(
        {ZoneName, ~"v1", [soa_rr(ZoneName), a_rr(Www, {192, 0, 2, 1})]}
    ),
    Discarded = erldns_zone_cache:stage_zone(
        {ZoneName, ~"v2", [soa_rr(ZoneName), a_rr(Www, {192, 0, 2, 2})]}
    ),
    ok = erldns_zone_cache:discard_zone(Discarded),
    ?assertEqual([], erldns_zone_cache:get_zone_records(Discarded)),
    Published = erldns_zone_cache:stage_zone(
        {ZoneName, ~"v3", [soa_rr(ZoneName), a_rr(Www, {192, 0, 2, 3})]}
    ),
    ok = erldns_zone_cache:commit_zone(Published),
    ok = erldns_zone_cache:discard_zone(Published),
    ok = erldns_zone_cache:commit_zone(Published),
    ?assertMatch([_, _], erldns_zone_cache:get_zone_records(ZoneName)).

%% A zone that a commit or a delete replaced stays readable for the grace period, however often it
%% is committed or discarded again meanwhile: a query that read its header may still be resolving.
replaced_zone_outlives_a_late_settle(_) ->
    ZoneName = unique_name(late_settle),
    Www = <<"www.", ZoneName/binary>>,
    First = erldns_zone_cache:stage_zone(
        {ZoneName, ~"v1", [soa_rr(ZoneName), a_rr(Www, {192, 0, 2, 1})]}
    ),
    ok = erldns_zone_cache:commit_zone(First),
    Second = erldns_zone_cache:stage_zone(
        {ZoneName, ~"v2", [soa_rr(ZoneName), a_rr(Www, {192, 0, 2, 2})]}
    ),
    ok = erldns_zone_cache:commit_zone(Second),
    ok = erldns_zone_cache:discard_zone(First),
    ?assertEqual({error, not_staged}, erldns_zone_cache:commit_zone(First)),
    erldns_zone_cache:delete_zone(ZoneName),
    ok = erldns_zone_cache:discard_zone(Second),
    ?assertEqual({error, not_staged}, erldns_zone_cache:commit_zone(Second)),
    ?assertMatch(
        {exact, [#dns_rr{data = #dns_rrdata_a{ip = {192, 0, 2, 1}}}]}, resolve_a(First, Www)
    ),
    ?assertMatch(
        {exact, [#dns_rr{data = #dns_rrdata_a{ip = {192, 0, 2, 2}}}]}, resolve_a(Second, Www)
    ).

%% The cache refuses a header that has no labels. This must not stop the cache, because the cache
%% owns the tables of all zones.
header_without_labels_spares_the_cache(_) ->
    application:set_env(erldns, zones, #{grace_period => 0}),
    ZoneName = unique_name(bystander),
    ok = erldns_zone_cache:put_zone({ZoneName, ~"v1", [soa_rr(ZoneName)]}),
    Cache = whereis(erldns_zone_cache),
    Ref = monitor(process, Cache),
    ?assertEqual({error, not_staged}, erldns_zone_cache:commit_zone(#zone{name = ZoneName})),
    receive
        {'DOWN', Ref, process, Cache, Reason} -> ct:fail({cache_stopped, Reason})
    after 500 -> demonitor(Ref, [flush])
    end,
    ?assertMatch(#zone{}, erldns_zone_cache:lookup_zone(ZoneName)).

%% A process that stages a zone and dies before settling it would leave its records behind, out of
%% reach of anything keyed by zone. A commit arriving later finds nothing to publish, and takes with
%% it whatever was written into the generation meanwhile, once the grace period has passed.
staged_zone_is_dropped_with_its_owner(_) ->
    application:set_env(erldns, zones, #{grace_period => 0}),
    ZoneName = unique_name(abandoned),
    Www = <<"www.", ZoneName/binary>>,
    ok = erldns_zone_cache:put_zone(
        {ZoneName, ~"v1", [soa_rr(ZoneName), a_rr(Www, {192, 0, 2, 1})]}
    ),
    Staged = stage_elsewhere({ZoneName, ~"v2", [soa_rr(ZoneName), a_rr(Www, {192, 0, 2, 2})]}),
    eventually(fun() -> [] =:= erldns_zone_cache:get_zone_records(Staged) end),
    Mail = <<"mail.", ZoneName/binary>>,
    Late = erldns_zone_cache:stage_zone_rrset(Staged, Mail, ?DNS_TYPE_A, [
        a_rr(Mail, {192, 0, 2, 3})
    ]),
    ?assertEqual({error, not_staged}, erldns_zone_cache:commit_zone(Late)),
    eventually(fun() -> [] =:= erldns_zone_cache:get_zone_records(Late) end),
    ?assertMatch(
        {exact, [#dns_rr{data = #dns_rrdata_a{ip = {192, 0, 2, 1}}}]},
        resolve_a(erldns_zone_cache:lookup_zone(ZoneName), Www)
    ).

%% Only the owner's exit drops a staged zone: another process may settle it while the owner lives,
%% as erldnsimple's monitor does for its fetchers, and its exit afterwards changes nothing.
staged_zone_outlives_a_hand_off_while_its_owner_lives(_) ->
    ZoneName = unique_name(handed_off),
    Www = <<"www.", ZoneName/binary>>,
    Parent = self(),
    Owner = spawn(fun() ->
        Parent !
            {staged, erldns_zone_cache:stage_zone({ZoneName, ~"v1", [a_rr(Www, {192, 0, 2, 1})]})},
        receive
            exit -> ok
        end
    end),
    Staged =
        receive
            {staged, Zone} -> Zone
        end,
    ok = erldns_zone_cache:commit_zone(Staged),
    Ref = monitor(process, Owner),
    Owner ! exit,
    receive
        {'DOWN', Ref, process, Owner, _} -> ok
    end,
    _ = sys:get_state(erldns_zone_cache),
    ?assertMatch([_], erldns_zone_cache:get_zone_records(ZoneName)).

%% A staging that fails, here on a key that cannot sign, writes nothing: a caller that catches the
%% error and carries on would otherwise leave an entry behind that no exit of its own cleans up.
staging_that_fails_leaves_nothing_behind(_) ->
    ZoneName = unique_name(unsignable),
    Unsignable = #keyset{
        key_signing_key = not_a_key,
        key_signing_key_tag = 1,
        key_signing_alg = 8,
        zone_signing_key = not_a_key,
        zone_signing_key_tag = 2,
        zone_signing_alg = 8,
        inception = 0,
        valid_until = 1
    },
    Staged = ets:info(erldns_staged_zones, size),
    ?assertError(
        _, erldns_zone_cache:stage_zone({ZoneName, ~"v1", [soa_rr(ZoneName)], [Unsignable]})
    ),
    ?assertEqual(Staged, ets:info(erldns_staged_zones, size)).

stage_elsewhere(Input) ->
    Parent = self(),
    {Pid, Ref} = spawn_monitor(fun() -> Parent ! {staged, erldns_zone_cache:stage_zone(Input)} end),
    receive
        {'DOWN', Ref, process, Pid, normal} -> ok
    end,
    receive
        {staged, Staged} -> Staged
    end.

%% The records a commit or a delete leaves behind are dropped once the grace period has passed.
replaced_zone_is_dropped_after_the_grace_period(_) ->
    application:set_env(erldns, zones, #{grace_period => 0}),
    ZoneName = unique_name(grace),
    Www = <<"www.", ZoneName/binary>>,
    ok = erldns_zone_cache:put_zone(
        {ZoneName, ~"v1", [soa_rr(ZoneName), a_rr(Www, {192, 0, 2, 1})]}
    ),
    Replaced = erldns_zone_cache:lookup_zone(ZoneName),
    ok = erldns_zone_cache:put_zone(
        {ZoneName, ~"v2", [soa_rr(ZoneName), a_rr(Www, {192, 0, 2, 2})]}
    ),
    eventually(fun() -> [] =:= erldns_zone_cache:get_zone_records(Replaced) end),
    Deleted = erldns_zone_cache:lookup_zone(ZoneName),
    ?assertMatch([_, _], erldns_zone_cache:get_zone_records(Deleted)),
    erldns_zone_cache:delete_zone(ZoneName),
    ?assertEqual(zone_not_found, erldns_zone_cache:lookup_zone(ZoneName)),
    eventually(fun() -> [] =:= erldns_zone_cache:get_zone_records(Deleted) end).

%% Several RRSets of a name, one of them removed, with the sync counter of one only
put_zone_rrsets_writes_them_at_once(_) ->
    ZoneName = unique_name(rrsets),
    Www = <<"www.", ZoneName/binary>>,
    Txt = #dns_rr{
        name = Www, type = ?DNS_TYPE_TXT, ttl = 300, data = #dns_rrdata_txt{txt = [~"a"]}
    },
    Aaaa = #dns_rr{
        name = Www,
        type = ?DNS_TYPE_AAAA,
        ttl = 300,
        data = #dns_rrdata_aaaa{ip = {8193, 3512, 0, 0, 0, 0, 0, 1}}
    },
    ok = erldns_zone_cache:put_zone(
        {ZoneName, ~"v1", [soa_rr(ZoneName), a_rr(Www, {192, 0, 2, 1}), Txt]}
    ),
    A = a_rr(Www, {192, 0, 2, 2}),
    RRSets = [{?DNS_TYPE_A, [A]}, {?DNS_TYPE_AAAA, [Aaaa]}, {?DNS_TYPE_TXT, []}],
    ?assertEqual(
        ok, erldns_zone_cache:put_zone_rrsets(ZoneName, ~"v2", Www, RRSets, {?DNS_TYPE_A, 7})
    ),
    ?assertEqual(lists:sort([A, Aaaa]), lists:sort(erldns_zone_cache:get_records_by_name(Www))),
    ?assertMatch(#zone{record_count = 3, version = ~"v2"}, erldns_zone_cache:lookup_zone(ZoneName)),
    ?assertEqual(7, erldns_zone_cache:get_rrset_sync_counter(ZoneName, Www, ?DNS_TYPE_A)),
    ?assertEqual(0, erldns_zone_cache:get_rrset_sync_counter(ZoneName, Www, ?DNS_TYPE_AAAA)),
    ?assertEqual(
        zone_not_found,
        erldns_zone_cache:put_zone_rrsets(~"missing.test", ~"v1", Www, RRSets, {?DNS_TYPE_A, 1})
    ).

%% The write removes a delegation and adds a TXT RRSet. The zone is then authoritative for the name,
%% thus the TXT RRSet must have an RRSIG. The order of the RRSets in the list must not change this.
put_zone_rrsets_signs_after_delegation_removal(_) ->
    Signatures = fun(Order) ->
        ZoneName = unique_name(undelegated),
        Sub = <<"sub.", ZoneName/binary>>,
        put_signed_zone(ZoneName, [ns_rr(Sub)]),
        RRSets = Order([{?DNS_TYPE_NS, []}, {?DNS_TYPE_TXT, [txt_rr(Sub)]}]),
        Counter = {?DNS_TYPE_TXT, 1},
        ok = erldns_zone_cache:put_zone_rrsets(ZoneName, ~"v2", Sub, RRSets, Counter),
        ?assertMatch([_], erldns_zone_cache:get_records_by_name_and_type(Sub, ?DNS_TYPE_TXT)),
        ?assertEqual([], erldns_zone_cache:get_records_by_name_and_type(Sub, ?DNS_TYPE_NS)),
        signatures_covering(Sub, ?DNS_TYPE_TXT)
    end,
    NsFirst = fun(RRSets) -> RRSets end,
    ?assertMatch([_], Signatures(NsFirst), "NS first"),
    ?assertMatch([_], Signatures(fun lists:reverse/1), "TXT first").

%% The write adds a delegation and its glue. The glue is not authoritative, thus it must not have an
%% RRSIG. The order of the RRSets in the list must not change this.
put_zone_rrsets_leaves_glue_unsigned(_) ->
    Signatures = fun(Order) ->
        ZoneName = unique_name(delegated),
        Sub = <<"sub.", ZoneName/binary>>,
        put_signed_zone(ZoneName, []),
        RRSets = Order([{?DNS_TYPE_NS, [ns_rr(Sub)]}, {?DNS_TYPE_A, [a_rr(Sub, {192, 0, 2, 1})]}]),
        Counter = {?DNS_TYPE_NS, 1},
        ok = erldns_zone_cache:put_zone_rrsets(ZoneName, ~"v2", Sub, RRSets, Counter),
        ?assertMatch([_], erldns_zone_cache:get_records_by_name_and_type(Sub, ?DNS_TYPE_A)),
        ?assertMatch([_], erldns_zone_cache:get_records_by_name_and_type(Sub, ?DNS_TYPE_NS)),
        signatures_covering(Sub, ?DNS_TYPE_A)
    end,
    NsFirst = fun(RRSets) -> RRSets end,
    ?assertEqual([], Signatures(NsFirst), "NS first"),
    ?assertEqual([], Signatures(fun lists:reverse/1), "A first").

%% A name changed from an A RRSet to a CNAME RRSet and back has the RRSet written, and only that one
put_zone_rrsets_replaces_one_rrset_with_another(_) ->
    ZoneName = unique_name(replaced_rrset),
    Www = <<"www.", ZoneName/binary>>,
    A = a_rr(Www, {192, 0, 2, 1}),
    Cname = #dns_rr{
        name = Www, type = ?DNS_TYPE_CNAME, ttl = 300, data = #dns_rrdata_cname{dname = ZoneName}
    },
    ok = erldns_zone_cache:put_zone({ZoneName, ~"v1", [soa_rr(ZoneName), A]}),
    Written = fun(Digest, RRSets) ->
        ok = erldns_zone_cache:put_zone_rrsets(ZoneName, Digest, Www, RRSets, {?DNS_TYPE_A, 1}),
        Zone = erldns_zone_cache:lookup_zone(ZoneName),
        erldns_zone_cache:get_records_by_name_resolved(Zone, dns_domain:split(Www))
    end,
    ?assertEqual({exact, [Cname]}, Written(~"v2", [{?DNS_TYPE_A, []}, {?DNS_TYPE_CNAME, [Cname]}])),
    ?assertEqual({exact, [A]}, Written(~"v3", [{?DNS_TYPE_CNAME, []}, {?DNS_TYPE_A, [A]}])),
    ?assertMatch(#zone{record_count = 2, version = ~"v3"}, erldns_zone_cache:lookup_zone(ZoneName)).

%% The second RRSet of the write cannot be signed, thus the write fails. The first RRSet must not
%% stay in the zone, because the zone keeps its old version.
put_zone_rrsets_failure_changes_nothing(_) ->
    ZoneName = unique_name(failed_update),
    Www = <<"www.", ZoneName/binary>>,
    Old = a_rr(Www, {192, 0, 2, 1}),
    put_signed_zone(ZoneName, [Old]),
    Before = erldns_zone_cache:lookup_zone(ZoneName),
    Unsignable = (txt_rr(Www))#dns_rr{data = #dns_rrdata_txt{txt = not_a_text}},
    RRSets = [{?DNS_TYPE_A, [a_rr(Www, {192, 0, 2, 2})]}, {?DNS_TYPE_TXT, [Unsignable]}],
    ?assertError(
        _, erldns_zone_cache:put_zone_rrsets(ZoneName, ~"v2", Www, RRSets, {?DNS_TYPE_A, 7})
    ),
    ?assertEqual(Before, erldns_zone_cache:lookup_zone(ZoneName)),
    ?assertEqual(0, erldns_zone_cache:get_rrset_sync_counter(ZoneName, Www, ?DNS_TYPE_A)),
    ?assertEqual([Old], erldns_zone_cache:get_records_by_name_and_type(Www, ?DNS_TYPE_A)).

%% A single RRSet that cannot be signed fails before any of its records is written
put_zone_rrsets_failure_of_one_rrset_changes_nothing(_) ->
    ZoneName = unique_name(failed_rrset),
    Www = <<"www.", ZoneName/binary>>,
    Old = txt_rr(Www),
    put_signed_zone(ZoneName, [Old]),
    Before = erldns_zone_cache:lookup_zone(ZoneName),
    Unsignable = (txt_rr(Www))#dns_rr{data = #dns_rrdata_txt{txt = not_a_text}},
    ?assertError(
        _,
        erldns_zone_cache:put_zone_rrsets(
            ZoneName, ~"v2", Www, [{?DNS_TYPE_TXT, [Unsignable]}], {?DNS_TYPE_TXT, 7}
        )
    ),
    ?assertEqual(Before, erldns_zone_cache:lookup_zone(ZoneName)),
    ?assertEqual([Old], erldns_zone_cache:get_records_by_name_and_type(Www, ?DNS_TYPE_TXT)),
    ?assertMatch([_], signatures_covering(Www, ?DNS_TYPE_TXT)).

%% A record outside its zone, or above its apex, can never be answered: the zone loads without it
out_of_zone_records_are_ignored(_) ->
    ok = capture_log_reports(?FUNCTION_NAME),
    ZoneName = unique_name(out_of_zone),
    Www = <<"www.", ZoneName/binary>>,
    Records = [
        soa_rr(ZoneName),
        a_rr(Www, {192, 0, 2, 1}),
        ptr_rr(~"2.0.192.in-addr.arpa.", Www),
        txt_rr(~"com.")
    ],
    ok = erldns_zone_cache:put_zone({ZoneName, ~"v1", Records}),
    Zone = erldns_zone_cache:lookup_zone(ZoneName),
    ?assertMatch(#zone{record_count = 2}, Zone),
    ?assertMatch([_, _], erldns_zone_cache:get_zone_records(Zone)),
    ?assertEqual([], out_of_zone_entries(Zone)),
    ?assertMatch(
        #{zone := ZoneName, names := [~"2.0.192.in-addr.arpa.", ~"com."]},
        log_report(out_of_zone_records_ignored)
    ).

%% Nor are they signed, and the zone counts only the records it holds
out_of_zone_records_are_left_unsigned(_) ->
    ZoneName = unique_name(signed_out_of_zone),
    put_signed_zone(ZoneName, [ptr_rr(~"2.0.192.in-addr.arpa.", ZoneName)]),
    Zone = erldns_zone_cache:lookup_zone(ZoneName),
    ?assertEqual([], out_of_zone_entries(Zone)),
    ?assertEqual(Zone#zone.record_count, length(erldns_zone_cache:get_zone_records(Zone))).

%% An update outside the zone writes nothing, but the zone still takes its digest
out_of_zone_rrsets_are_ignored(_) ->
    ok = capture_log_reports(?FUNCTION_NAME),
    ZoneName = unique_name(out_of_zone_rrset),
    Name = ~"2.0.192.in-addr.arpa.",
    put_signed_zone(ZoneName, []),
    #zone{record_count = Count} = erldns_zone_cache:lookup_zone(ZoneName),
    Ptr = ptr_rr(Name, ZoneName),
    ok = erldns_zone_cache:put_zone_rrset({ZoneName, ~"v2", [Ptr]}, Name, ?DNS_TYPE_PTR, 1),
    ?assertMatch(
        #{zone := ZoneName, rrset := Name, type := ?DNS_TYPE_PTR},
        log_report(out_of_zone_rrset_ignored)
    ),
    RRSets = [{?DNS_TYPE_PTR, []}, {?DNS_TYPE_TXT, [txt_rr(Name)]}],
    ok = erldns_zone_cache:put_zone_rrsets(ZoneName, ~"v3", Name, RRSets, {?DNS_TYPE_TXT, 1}),
    ok = erldns_zone_cache:delete_zone_rrset(ZoneName, ~"v4", Name, ?DNS_TYPE_TXT, 2),
    Zone = erldns_zone_cache:lookup_zone(ZoneName),
    ?assertMatch(#zone{record_count = Count, version = ~"v4"}, Zone),
    ?assertEqual([], out_of_zone_entries(Zone)).

%% Each generation dropped, discarded, abandoned, replaced or deleted, is reported with its zone
dropped_generations_are_reported(_) ->
    {ok, _} = application:ensure_all_started(telemetry),
    application:set_env(erldns, zones, #{grace_period => 0}),
    Self = self(),
    Report = fun(_, _, #{zone_labels := Labels, gen := Gen}, _) ->
        Self ! {dropped, Labels, Gen}
    end,
    ok = telemetry:attach(?FUNCTION_NAME, [erldns, zone, drop], Report, nil),
    ZoneName = unique_name(dropped),
    Zone = fun(Version) -> {ZoneName, Version, [soa_rr(ZoneName)]} end,
    ok = erldns_zone_cache:put_zone(Zone(~"v1")),
    #zone{gen = Replaced} = erldns_zone_cache:lookup_zone(ZoneName),
    #zone{gen = Discarded} = Staged = erldns_zone_cache:stage_zone(Zone(~"v2")),
    ok = erldns_zone_cache:discard_zone(Staged),
    #zone{gen = Abandoned} = stage_elsewhere(Zone(~"v3")),
    ok = erldns_zone_cache:put_zone(Zone(~"v4")),
    #zone{gen = Deleted} = erldns_zone_cache:lookup_zone(ZoneName),
    erldns_zone_cache:delete_zone(ZoneName),
    Dropped = [Discarded, Abandoned, Replaced, Deleted],
    lists:foreach(fun(Gen) -> assert_dropped(dns_domain:split(ZoneName), Gen) end, Dropped),
    telemetry:detach(?FUNCTION_NAME).

%% Each generation must have one drop event only, although a process settles it again after the
%% drop. A header that the cache did not make has no generation, thus it must have no drop event.
drop_event_is_emitted_one_time(_) ->
    {ok, _} = application:ensure_all_started(telemetry),
    application:set_env(erldns, zones, #{grace_period => 0}),
    Self = self(),
    Report = fun(_, _, #{zone_labels := Labels, gen := Gen}, _) ->
        Self ! {dropped, Labels, Gen}
    end,
    ok = telemetry:attach(?FUNCTION_NAME, [erldns, zone, drop], Report, nil),
    try
        Zone = fun(ZoneName) -> {ZoneName, ~"v1", [soa_rr(ZoneName)]} end,
        Discarded = erldns_zone_cache:stage_zone(Zone(unique_name(discarded))),
        ok = erldns_zone_cache:discard_zone(Discarded),
        ok = erldns_zone_cache:discard_zone(Discarded),
        Abandoned = stage_elsewhere(Zone(unique_name(abandoned))),
        assert_dropped(Abandoned#zone.labels, Abandoned#zone.gen),
        ?assertEqual({error, not_staged}, erldns_zone_cache:commit_zone(Abandoned)),
        ReplacedName = unique_name(replaced),
        Replaced = erldns_zone_cache:stage_zone(Zone(ReplacedName)),
        ok = erldns_zone_cache:commit_zone(Replaced),
        ok = erldns_zone_cache:put_zone(Zone(ReplacedName)),
        ?assertEqual({error, not_staged}, erldns_zone_cache:commit_zone(Replaced)),
        HandMade = erldns_zones:build_zone(unique_name(hand_made), ~"v1", [], []),
        ?assertEqual({error, not_staged}, erldns_zone_cache:commit_zone(HandMade)),
        ct:sleep(200),
        %% The test already received one event of the abandoned generation
        Counts = #{
            discarded => count_dropped(Discarded),
            abandoned => 1 + count_dropped(Abandoned),
            replaced => count_dropped(Replaced),
            hand_made => count_dropped(HandMade)
        },
        ?assertEqual(
            #{discarded => 1, abandoned => 1, replaced => 1, hand_made => 0}, Counts
        )
    after
        telemetry:detach(?FUNCTION_NAME)
    end.

%% A write into a dropped generation must not cause a second drop event for that generation.
drop_event_is_emitted_one_time_after_a_write(_) ->
    {ok, _} = application:ensure_all_started(telemetry),
    application:set_env(erldns, zones, #{grace_period => 0}),
    Self = self(),
    Report = fun(_, _, #{zone_labels := Labels, gen := Gen}, _) ->
        Self ! {dropped, Labels, Gen}
    end,
    ok = telemetry:attach(?FUNCTION_NAME, [erldns, zone, drop], Report, nil),
    try
        ZoneName = unique_name(written_after_drop),
        Www = <<"www.", ZoneName/binary>>,
        Staged = erldns_zone_cache:stage_zone({ZoneName, ~"v1", [soa_rr(ZoneName)]}),
        ok = erldns_zone_cache:discard_zone(Staged),
        A = a_rr(Www, {192, 0, 2, 1}),
        Written = erldns_zone_cache:stage_zone_rrset(Staged, Www, ?DNS_TYPE_A, [A]),
        ?assertEqual({error, not_staged}, erldns_zone_cache:commit_zone(Written)),
        ct:sleep(200),
        ?assertEqual(1, count_dropped(Staged))
    after
        telemetry:detach(?FUNCTION_NAME)
    end.

%% A late commit of a replaced zone can drop its records before the replacement does. The drop that
%% the replacement scheduled must still report the generation.
drop_event_outlives_an_early_settle(_) ->
    {ok, _} = application:ensure_all_started(telemetry),
    Self = self(),
    Report = fun(_, _, #{zone_labels := Labels, gen := Gen}, _) ->
        Self ! {dropped, Labels, Gen}
    end,
    ok = telemetry:attach(?FUNCTION_NAME, [erldns, zone, drop], Report, nil),
    try
        ZoneName = unique_name(settled_early),
        Zone = fun(Version) -> {ZoneName, Version, [soa_rr(ZoneName)]} end,
        application:set_env(erldns, zones, #{grace_period => 300}),
        ok = erldns_zone_cache:put_zone(Zone(~"v1")),
        Replaced = erldns_zone_cache:lookup_zone(ZoneName),
        ok = erldns_zone_cache:put_zone(Zone(~"v2")),
        application:set_env(erldns, zones, #{grace_period => 0}),
        ?assertEqual({error, not_staged}, erldns_zone_cache:commit_zone(Replaced)),
        ct:sleep(600),
        ?assertEqual(1, count_dropped(Replaced))
    after
        telemetry:detach(?FUNCTION_NAME)
    end.

assert_dropped(ZoneLabels, Gen) ->
    receive
        {dropped, ZoneLabels, Gen} -> ok
    after 1000 -> ct:fail({not_dropped, Gen})
    end.

count_dropped(#zone{labels = Labels, gen = Gen} = Zone) ->
    receive
        {dropped, Labels, Gen} -> 1 + count_dropped(Zone)
    after 0 -> 0
    end.

%% Compares every lookup built on lookup_element/4 and next/2 with the select-based helpers it
%% replaced, kept below as ref_*, over every name, ancestor and missing child of two zones written
%% back to back, so that next/2 runs off the first one into the second, and off the table's end.
lookups_match_the_select_reference(_) ->
    Names = [
        {~"", [soa, ns, a]},
        {~"www", [a, aaaa]},
        {~"*", [a]},
        {~"a.b.c", [a]},
        {~"*.a.b.c", [a]},
        {~"*.x.ent", [a]},
        {~"sub", [a]},
        {~"host.sub", [a]},
        {~"*.sub", [aaaa]},
        {~"deleg", [ns]},
        {~"ns.deleg", [a]},
        {~"z.ent2", [ns]},
        {~"zzz", [a]}
    ],
    %% Both names hash to the top of the generations, where the counter alone orders them.
    Zones = [
        equiv_zone(~"equiv-402694.test", Names),
        equiv_zone(~"equiv-1912883.test", lists:sublist(Names, 5))
    ],
    [#zone{gen = Gen1}, #zone{gen = Gen2}] = Zones,
    ?assertEqual([1 bsl 20 - 1, 1 bsl 20 - 1], [Gen1 bsr 39, Gen2 bsr 39]),
    %% Past the last name of the first zone lies the second; past the second, nothing.
    ?assertMatch({Gen2, _, _}, ets:next(erldns_zone_records_typed, {Gen1, [~"zzzz"], -1})),
    ?assertEqual('$end_of_table', ets:next(erldns_zone_records_typed, {Gen2, [~"zzzz"], -1})),
    Results = lists:flatmap(fun equiv_check/1, Zones),
    ?assertEqual([], [R || {_, _, Ref, New} = R <- Results, Ref =/= New]),
    Seen = fun(Check) -> lists:usort([outcome(New) || {C, _, _, New} <- Results, C =:= Check]) end,
    ?assertEqual([ent, exact, none], Seen(classify)),
    ?assertEqual([ent, exact, nxdomain, wildcard], Seen(existence)),
    ?assertEqual(
        [ent, exact, exact_empty, nxdomain, wildcard, wildcard_empty], Seen(typed_resolved)
    ),
    lists:foreach(fun(#zone{name = Name}) -> erldns_zone_cache:delete_zone(Name) end, Zones).

equiv_zone(ZoneName, Names) ->
    Records = [
        equiv_rr(join_name(Name, ZoneName), Type, ZoneName)
     || {Name, Types} <- Names, Type <- Types
    ],
    ok = erldns_zone_cache:put_zone({ZoneName, ~"v1", Records}),
    #zone{} = erldns_zone_cache:lookup_zone(ZoneName).

join_name(~"", ZoneName) -> ZoneName;
join_name(Name, ZoneName) -> <<Name/binary, ".", ZoneName/binary>>.

equiv_rr(Name, soa, ZoneName) ->
    (soa_rr(ZoneName))#dns_rr{name = Name};
equiv_rr(Name, ns, ZoneName) ->
    Data = #dns_rrdata_ns{dname = <<"ns.", ZoneName/binary>>},
    #dns_rr{name = Name, type = ?DNS_TYPE_NS, ttl = 300, data = Data};
equiv_rr(Name, a, _) ->
    a_rr(Name, {192, 0, 2, 1});
equiv_rr(Name, aaaa, _) ->
    Data = #dns_rrdata_aaaa{ip = {16#2001, 16#db8, 0, 0, 0, 0, 0, 1}},
    #dns_rr{name = Name, type = ?DNS_TYPE_AAAA, ttl = 300, data = Data}.

%% Every name in the zone, each of its ancestors, and a child and grandchild that do not exist.
equiv_check(#zone{labels = ZL, gen = Gen} = Zone) ->
    Stored = lists:usort([L || {{G, L, _}, _} <- ets:tab2list(erldns_zone_records_typed), G =:= Gen]),
    Queries = lists:usort(
        [[~"zzzz"], [~"0"]] ++
            [Q || L <- Stored, Q <- prefixes(L) ++ [L ++ [~"nope"], L ++ [~"nope", ~"deeper"]]]
    ),
    Types = [?DNS_TYPE_A, ?DNS_TYPE_AAAA, ?DNS_TYPE_NS, ?DNS_TYPE_SOA, ?DNS_TYPE_MX],
    lists:flatmap(
        fun(R) ->
            Labels = lists:reverse(R, ZL),
            [
                {classify, R, ref_class(ref_exists(Gen, R), ref_exists(Gen, R ++ '_')),
                    erldns_zone_cache:classify(Gen, R)},
                {existence, R, ref_existence(Gen, R),
                    erldns_zone_cache:zone_name_existence(Zone, Labels)},
                {resolved, R, ref_resolved(Gen, R, '_'),
                    erldns_zone_cache:get_records_by_name_resolved(Zone, Labels)},
                {in_zone, R, ref_exists(Gen, R), erldns_zone_cache:is_name_in_zone(Zone, Labels)},
                {in_any_zone, R, ref_in_any_zone(Gen, R), erldns_zone_cache:is_in_any_zone(Labels)},
                {zonecut, R, ref_zonecut(ZL, Gen, R, []),
                    erldns_zone_cache:get_zonecut(Zone, Labels)}
            ] ++
                lists:flatmap(
                    fun(T) ->
                        [
                            {typed, {R, T}, ref_typed(Gen, R, T),
                                erldns_zone_cache:get_records_by_name_and_type(Zone, Labels, T)},
                            {typed_resolved, {R, T}, ref_resolved(Gen, R, T),
                                erldns_zone_cache:get_records_by_name_and_type_resolved(
                                    Zone, Labels, T
                                )}
                        ]
                    end,
                    Types
                )
        end,
        Queries
    ).

%% `exact` stands for a row at L, and anything but `none` for a row at L or below it, L ++ '_'.
ref_class(true, true) -> exact;
ref_class(false, true) -> ent;
ref_class(false, false) -> none.

prefixes(L) ->
    [lists:sublist(L, N) || N <- lists:seq(0, length(L))].

outcome({exact, []}) -> exact_empty;
outcome({wildcard, []}) -> wildcard_empty;
outcome({Tag, [_ | _]}) -> Tag;
outcome(Other) -> Other.

ref_all(Gen, Labels) ->
    lists:append(ets:select(erldns_zone_records_typed, [{{{Gen, Labels, '_'}, '$1'}, [], ['$1']}])).

ref_typed(Gen, Labels, Type) ->
    lists:append(
        ets:select(erldns_zone_records_typed, [{{{Gen, Labels, Type}, '$1'}, [], ['$1']}])
    ).

ref_exists(Gen, Labels) ->
    Pattern = {{{Gen, Labels, '_'}, '_'}, [], [true]},
    case ets:select(erldns_zone_records_typed, [Pattern], 1) of
        {[true], _Continuation} -> true;
        '$end_of_table' -> false
    end.

ref_fetch(Gen, Labels, '_') -> ref_all(Gen, Labels);
ref_fetch(Gen, Labels, Type) -> ref_typed(Gen, Labels, Type).

ref_existence(Gen, Labels) ->
    case ref_exists(Gen, Labels) of
        true ->
            exact;
        false ->
            case ref_exists(Gen, Labels ++ '_') of
                true -> ent;
                false -> ref_wildcard_existence(Gen, lists:reverse(Labels))
            end
    end.

ref_wildcard_existence(_Gen, []) ->
    nxdomain;
ref_wildcard_existence(Gen, [_ | ParentReversed] = PathReversed) ->
    case ref_exists(Gen, lists:reverse(PathReversed) ++ '_') of
        true ->
            ref_wildcard_existence(Gen, ParentReversed);
        false ->
            case ref_exists(Gen, lists:reverse(ParentReversed, [~"*"])) of
                true -> wildcard;
                false -> ref_wildcard_existence(Gen, ParentReversed)
            end
    end.

ref_resolved(Gen, Labels, Type) ->
    case ref_fetch(Gen, Labels, Type) of
        [_ | _] = Records ->
            {exact, Records};
        [] when Type =/= '_' ->
            case ref_exists(Gen, Labels) of
                true -> {exact, []};
                false -> ref_missing(Gen, Labels, Type)
            end;
        [] ->
            ref_missing(Gen, Labels, Type)
    end.

ref_missing(Gen, Labels, Type) ->
    case ref_exists(Gen, Labels ++ '_') of
        true -> ent;
        false -> ref_resolved_wildcard(Gen, Labels, Type)
    end.

ref_resolved_wildcard(_Gen, [], _Type) ->
    nxdomain;
ref_resolved_wildcard(Gen, Labels, Type) ->
    Parent = lists:droplast(Labels),
    case ref_exists(Gen, Labels ++ '_') of
        true ->
            ref_resolved_wildcard(Gen, Parent, Type);
        false ->
            WildcardPath = Parent ++ [~"*"],
            case ref_fetch(Gen, WildcardPath, Type) of
                [_ | _] = Records ->
                    {wildcard, Records};
                [] ->
                    case ref_exists(Gen, WildcardPath) of
                        true -> {wildcard, []};
                        false -> ref_resolved_wildcard(Gen, Parent, Type)
                    end
            end
    end.

ref_in_any_zone(Gen, []) ->
    ref_exists(Gen, []);
ref_in_any_zone(Gen, [_ | ParentLabels] = Labels) ->
    ref_exists(Gen, Labels) orelse ref_in_any_zone(Gen, ParentLabels).

ref_zonecut(_, _, [], _) ->
    none;
ref_zonecut(ZL, Gen, [Label | Rest], Prefix) ->
    Labels = Prefix ++ [Label],
    case ref_typed(Gen, Labels, ?DNS_TYPE_NS) of
        [] -> ref_zonecut(ZL, Gen, Rest, Labels);
        NSRecords -> {lists:reverse(Labels, ZL), NSRecords}
    end.

%% Lookups go through the generation of a header read from the cache, not of one built by hand.
cached(#zone{name = Name}) ->
    erldns_zone_cache:lookup_zone(dns_domain:to_lower(Name)).

resolve_a(Zone, Name) ->
    erldns_zone_cache:get_records_by_name_and_type_resolved(Zone, Name, ?DNS_TYPE_A).

soa_rr(ZoneName) ->
    #dns_rr{
        name = ZoneName,
        type = ?DNS_TYPE_SOA,
        data = #dns_rrdata_soa{
            mname = <<"ns1.", ZoneName/binary>>,
            rname = <<"admin.", ZoneName/binary>>,
            serial = 1,
            refresh = 1,
            retry = 1,
            expire = 1,
            minimum = 1
        },
        ttl = 3600
    }.

a_rr(Name, Ip) ->
    #dns_rr{name = Name, type = ?DNS_TYPE_A, ttl = 300, data = #dns_rrdata_a{ip = Ip}}.

ns_rr(Name) ->
    Data = #dns_rrdata_ns{dname = ~"ns1.example.net"},
    #dns_rr{name = Name, type = ?DNS_TYPE_NS, ttl = 300, data = Data}.

txt_rr(Name) ->
    #dns_rr{name = Name, type = ?DNS_TYPE_TXT, ttl = 300, data = #dns_rrdata_txt{txt = [~"a"]}}.

ptr_rr(Name, Target) ->
    #dns_rr{name = Name, type = ?DNS_TYPE_PTR, ttl = 300, data = #dns_rrdata_ptr{dname = Target}}.

%% The entries of a zone's generation that are not keyed by labels within the zone
out_of_zone_entries(#zone{gen = Gen}) ->
    Spec = [{{{Gen, '$1', '_'}, '$2'}, [{'not', {is_list, '$1'}}], ['$2']}],
    ets:select(erldns_zone_records_typed, Spec).

capture_log_reports(TestCase) ->
    _ = logger:remove_handler(TestCase),
    logger:add_handler(TestCase, ?MODULE, #{config => #{pid => self()}}).

%% `logger_handler' callback for `capture_log_reports/1'
log(#{msg := {report, #{what := _} = Report}}, #{config := #{pid := Pid}}) ->
    Pid ! {log_report, Report},
    ok;
log(_, _) ->
    ok.

log_report(What) ->
    receive
        {log_report, #{what := What} = Report} -> Report
    after 1000 -> ct:fail({no_log_report, What})
    end.

put_signed_zone(ZoneName, Records) ->
    Keysets = erldns_zone_decoder:parse_keysets([
        #{
            ~"ksk" => ksk_private_key(),
            ~"ksk_alg" => 8,
            ~"ksk_keytag" => 37440,
            ~"zsk" => zsk_private_key(),
            ~"zsk_alg" => 8,
            ~"zsk_keytag" => 49016,
            ~"inception" => ~"2016-11-14T11:36:58Z",
            ~"until" => ~"2017-02-12T11:36:58Z"
        }
    ]),
    ok = erldns_zone_cache:put_zone({ZoneName, ~"v1", [soa_rr(ZoneName) | Records], Keysets}).

signatures_covering(Name, Type) ->
    lists:filter(
        erldns_records:match_type_covered(Type),
        erldns_zone_cache:get_records_by_name_and_type(Name, ?DNS_TYPE_RRSIG)
    ).

%% A zone whose www A RRSet was last written at `Counter`.
zone_with_counted_rrset(TestCase, Counter) ->
    ZoneName = unique_name(TestCase),
    RRFqdn = <<"www.", ZoneName/binary>>,
    Record = a_rr(RRFqdn, {192, 0, 2, 1}),
    ok = erldns_zone_cache:put_zone({ZoneName, ~"v1", [soa_rr(ZoneName), Record]}),
    ok = erldns_zone_cache:put_zone_rrset(
        {ZoneName, ~"v1", [Record]}, RRFqdn, ?DNS_TYPE_A, Counter
    ),
    {ZoneName, RRFqdn}.

rrset_sync_counter(ZoneName, RRFqdn) ->
    erldns_zone_cache:get_rrset_sync_counter(ZoneName, RRFqdn, ?DNS_TYPE_A).

eventually(Fun) ->
    eventually(Fun, 100).

eventually(Fun, 0) ->
    ?assert(Fun());
eventually(Fun, Tries) ->
    case Fun() of
        true ->
            ok;
        false ->
            ct:sleep(10),
            eventually(Fun, Tries - 1)
    end.

init_supervision_tree(Config, Role) ->
    Self = self(),
    Fun = fun() ->
        setup_test(Config, Role),
        Self ! continue,
        receive
            stop -> ok
        end
    end,
    Pid = spawn(Fun),
    receive
        continue -> ok
    end,
    {Role, Pid}.

setup_test(_Config, loader) ->
    application:set_env(erldns, zones, #{pipeline => ?SAMPLE_PIPELINE}),
    {ok, _} = erldns_zones:start_link();
setup_test(Config, cache) ->
    {ok, _} = erldns_zones:start_link(),
    DataDir = proplists:get_value(data_dir, Config),
    LoadConfig1 = #{path => filename:join(DataDir, "standard.json")},
    ?assertMatch(1, erldns_zone_loader:load_zones(LoadConfig1)),
    LoadConfig2 = #{path => filename:join(DataDir, "dnssec-zone.json")},
    ?assertMatch(1, erldns_zone_loader:load_zones(LoadConfig2));
setup_test(_Config, codec) ->
    {ok, _CachePid} = erldns_zone_cache:start_link(),
    {ok, _WorkerPid} = erldns_zone_pipeline_worker:start_link(),
    case ets:info(erldns_zones_table) of
        undefined -> erlang:error(ets_table_not_found);
        _ -> ok
    end.

unique_name(TestCase) ->
    Name = atom_to_binary(TestCase),
    UniqueId = integer_to_binary(erlang:unique_integer([positive, monotonic])),
    dns_domain:to_lower(erlang:iolist_to_binary([Name, ~".", UniqueId, ~".com."])).

ksk_private_key() ->
    <<
        "-----BEGIN RSA PRIVATE KEY-----\nMIICXAIBAAKBgQCn9Iv82vkFiv8ts8K9jzUzfp3UEZx+76r+X9A4GOFfYbx3USCh\nEW0fLYT/Q"
        "kAM8/SiTkEXzZPqhrV083mp5VLYNLxic2ii6DrwvyGpENVPJnDQMu+C\nfKMyb9IWcm9MkeHh8t/ovsCQAEJWIPTnzv8rlQcDU44c3qgTpHS"
        "U8htjdwICBAEC\ngYEAlpYTHWYrcd0HQXO3F9lPqwwfHUt7VBaSEUYrk3N3ZYCWvmV1qyKbB/kb1SBs\n4GfW1vP966HXCffnX92LDXYxi7I"
        "t3TJaKmo8aF/leN7w8WLNJXUayEoQKUfKLprj\nN14Jx/tgMu7I/BOoHId8b7e57pBKtDiSF6WWn3K7tNPbfmkCQQDST41m62mC4MAa\nDsU"
        "dyM0Vg/tjduGqnygryCDEXDabdg95a3wMk0SQCQzZFHGNYnsXcffTqGs/y+5w\nQWxyOGSNAkEAzHFkDJla30NiiKvhu7dY+0+dGrfMA7pNU"
        "h+LGdXe5QFdjwwxqPbF\n7NMGXKMdB8agSCxGZC3bxdvYNF9LULzhEwJABpDYNSoQx+UMvaEN5XTpLmCHuS1r\nsmhfKZPcDx8Z7mAYda3wZ"
        "EuHQq+cf6i5XhOO9P5QKpKeslHLAMHa7NaNgQJBAI03\nGGacYLwui32fbzb8BYRg82Kga/OW6btY+O6hNs6iSR2gBlQ9j3Tgrzo+N4R/NQS"
        "l\nc05wGO2RnBUwlu0XUckCQHfHsWHVrrADTpalbv+FTDyWd0ouHXBmDecVZh3e7/ue\ncdMoblzeasvgp8CjFa9U+uDozY+aL6TNIpG++nn"
        "4lNw=\n-----END RSA PRIVATE KEY-----\n"
    >>.

zsk_private_key() ->
    <<
        "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK8YnU+YqBxD/EDwVeHZsJillAJ80PCnLU+/rlGrlzgw+eabF8jT\nCaEwnpE74"
        "YHCLegKAAn+efeZrT/EBBrzlacCAgIBAkBh9VGFW2SJk1I9SBQaDIA9\nchdrrx+PHibSyozwT4eAPmd6OFoLausc7ls6v9evPeb+Yj3g0JX"
        "vTGp6BgNhFqLR\nAiEA1+ievAEBVM6IlOmpiTwlaWe/HV6MokBBq1G/tvJS0M8CIQDPm/DUsoTEv/Jj\n6O3U9hNcPLbvKMMGld2wbf7nrQm"
        "zqQIhAJrhwTaFdjnXhmfUB9a33vRIbSaIsLxA\nDyuM+03XP+YhAiEAmJIJz7WX9uPkCIy8wO655Hh4dt4UkBFRE98OqkHIwGkCIFFv\nN8r"
        "JojI+oEiJyNjEjWZD4qoUMUp3+YBl0htAJUE2\n-----END RSA PRIVATE KEY-----\n"
    >>.

input() ->
    ~"""
    {
      "name": "example.com",
      "records": [
        {
          "context": [
            "anycast"
          ],
          "data": {
            "expire": 604800,
            "minimum": 300,
            "mname": "ns1.dnsimple.com",
            "refresh": 86400,
            "retry": 7200,
            "rname": "admin.dnsimple.com",
            "serial": 1597990915
          },
          "name": "example.com",
          "ttl": 3600,
          "type": "SOA"
        },
        {
          "context": [
            "anycast"
          ],
          "data": { "dname": "ns1.dnsimple.com" },
          "name": "example.com",
          "ttl": 3600,
          "type": "NS"
        },
        {
          "context": [
            "anycast"
          ],
          "data": { "dname": "ns2.dnsimple.com" },
          "name": "example.com",
          "ttl": 3600,
          "type": "NS"
        },
        {
          "context": [
            "anycast"
          ],
          "data": { "dname": "ns3.dnsimple.com" },
          "name": "example.com",
          "ttl": 3600,
          "type": "NS"
        },
        {
          "context": [
            "anycast"
          ],
          "data": { "dname": "ns4.dnsimple.com" },
          "name": "example.com",
          "ttl": 3600,
          "type": "NS"
        },
        {
          "context": [],
          "data": { "ip": "5.4.3.2" },
          "name": "*.qa.example.com",
          "ttl": 3600,
          "type": "A"
        },
        {
          "context": [],
          "data": { "ip": "1.2.3.4" },
          "name": "example.com",
          "ttl": 3600,
          "type": "A"
        },
        {
          "context": [],
          "data": { "ip": "2001:db8:0:0:0:0:2:1" },
          "name": "example.com",
          "ttl": 3600,
          "type": "AAAA"
        },
        {
          "context": [],
          "data": { "dname": "example.com" },
          "name": "www.example.com",
          "ttl": 3600,
          "type": "CNAME"
        },
        {
          "context": [],
          "data": {
            "flags": 0,
            "tag": "issue",
            "value": "comodoca.com"
          },
          "name": "example.com",
          "ttl": 3600,
          "type": "CAA"
        },
        {
          "context": [],
          "data": {
            "exchange": "mailserver.foo.com",
            "preference": 10
          },
          "name": "example.com",
          "ttl": 3600,
          "type": "MX"
        },
        {
          "context": [],
          "data": {
            "txts": ["this is a test"]
          },
          "name": "example.com",
          "ttl": 3600,
          "type": "TXT"
        },
        {
          "context": [],
          "data": { "txts": ["v=spf1 a mx ~all"] },
          "name": "example.com",
          "ttl": 3600,
          "type": "TXT"
        },
        {
          "context": [],
          "data": {
            "alg": 3,
            "fp": "ABC123",
            "fptype": 2
          },
          "name": "example.com",
          "ttl": 3600,
          "type": "SSHFP"
        },
        {
          "context": [],
          "data": {
            "port": 3333,
            "priority": 20,
            "target": "example.net",
            "weight": 10
          },
          "name": "_foo._bar.example.com",
          "ttl": 3600,
          "type": "SRV"
        },
        {
          "context": [],
          "data": {
            "flags": "u",
            "order": 5,
            "preference": 10,
            "regexp": "https://example\\.net",
            "replacement": "example.org",
            "services": "foo"
          },
          "name": "example.com",
          "ttl": 3600,
          "type": "NAPTR"
        },
        {
          "context": [
            "SV1"
          ],
          "data": { "ip": "5.5.5.5" },
          "name": "example.com",
          "ttl": 3600,
          "type": "A"
        },
        {
          "context": [],
          "data": {
            "cpu": "cpu",
            "os": "os"
          },
          "name": "example.com",
          "ttl": 3600,
          "type": "HINFO"
        },
        {
          "context": [],
          "data": {
            "alg": 8,
            "flags": 257,
            "key_tag": 0,
            "protocol": 3,
            "public_key": "AwEAAcFwY/oPw5JPGTT2qf2opNMpNAopxC6xWvGO2QAKA7ERAzKYsiXt7j1/ttJjgnLS2Qj30bbnRyazj7Lg9oZcmiJ4/cfBHLBczzaxtqwZrxX1rcQz1OpU/hnq4W5Rsk2i1hxdpRjLnVfddVFD3GDDgIEjvaiKtaJcA61WtDDA08Ba90S7czkUh2Nfv7cTYEFhjnx0bdtapwRQEirHjzyAJqs="
          },
          "name": "example.com",
          "ttl": 3600,
          "type": "DNSKEY"
        },
        {
          "context": [],
          "data": {
            "alg": 8,
            "flags": 256,
            "key_tag": 0,
            "protocol": 3,
            "public_key": "AwEAAddpSYg8TvfhxHRTG1zrCPXWuG/gN0/q2dzQtM3um6zVl0sIFQKWfcdcowpim13K4euSqzltBB+XwDjv9fbWb6x i0mTF0c0NgOQ/Ctf5sQOBtGBkopbQgxDuXDTC1jJaUTVlzjN9m8KYoVacTbhMFBAtwn6LC1sEYfwiCsADk3cV"
          },
          "name": "example.com",
          "ttl": 3600,
          "type": "DNSKEY"
        },
        {
          "context": [],
          "data": {
            "alg": 8,
            "flags": 257,
            "key_tag": 0,
            "protocol": 3,
            "public_key": "AwEAAbPhmoznnzWMbx0h+RcyI+Bi2tzlOnd/AbZK7iXgGY62lZo442+6TpZNlkeFEqk+YKxUce70RWkG/LHuJeywfmPySSra2rYG3P3ntAgbcrbwMDa9cmYVEnS2+ObEFeqowcoe4kjzy5249skMn9Hl8D5pWXp0EbzOSuKSRDFEaGfNycvc8/VfcEi8LwUffTkq8ZFE9P6QEqyeDM4yO2XmoSs="
          },
          "name": "example.com",
          "ttl": 3600,
          "type": "DNSKEY"
        },
        {
          "context": [],
          "data": {
            "alg": 8,
            "flags": 256,
            "key_tag": 0,
            "protocol": 3,
            "public_key": "AwEAAdAKvoBtIj2GzLpawDNm/ztuuxIbU2lticK5lMwisLN8HY1QXjdFk+pOCHp1XsS2Odd6rQyy/IJvBEFFeeZDoyUeoa2i93STTETMZZ/dX1YtJPQnw8MJ0buxfeCxZGRVmbpu4p+YeZ2AFN1ZSziKD7HununBWFXQc7vHRK0QSBTH"
          },
          "name": "example.com",
          "ttl": 3600,
          "type": "DNSKEY"
        },
        {
          "context": [],
          "data": {
            "alg": 8,
            "flags": 257,
            "key_tag": 0,
            "protocol": 3,
            "public_key": "AwEAAbPhmoznnzWMbx0h+RcyI+Bi2tzlOnd/AbZK7iXgGY62lZo442+6TpZNlkeFEqk+YKxUce70RWkG/LHuJeywfmPySSra2rYG3P3ntAgbcrbwMDa9cmYVEnS2+ObEFeqowcoe4kjzy5249skMn9Hl8D5pWXp0EbzOSuKSRDFEaGfNycvc8/VfcEi8LwUffTkq8ZFE9P6QEqyeDM4yO2XmoSs="
          },
          "name": "example.com",
          "ttl": 3600,
          "type": "CDNSKEY"
        },
        {
          "context": [],
          "data": {
            "alg": 8,
            "digest": "933FE542B3351226B7D0460EBFCB3D48909106B052E803E04063ACC179D3664B",
            "digest_type": 2,
            "flags": 61079,
            "keytag": 0
          },
          "name": "example.com",
          "ttl": 3600,
          "type": "CDS"
        },
        {
          "context": [],
          "data": {
            "usage": 3,
            "selector": 1,
            "matching_type": 1,
            "certificate": "DE38C1C08EB239D76B45DA575C70151CE7DA13A935BF5FB887B4E43664D6F728"
          },
          "name": "_443._tcp.example.com",
          "ttl": 3600,
          "type": "TLSA"
        }
      ],
      "keys": [
        {
          "inception": "2020-12-02T08:38:09.631363Z",
          "ksk": "-----BEGIN RSA PRIVATE KEY-----\nMIIC7AIBAAKBoQDBcGP6D8OSTxk09qn9qKTTKTQKKcQusVrxjtkACgOxEQMymLIl\n7e49f7bSY4Jy0tkI99G250cms4+y4PaGXJoieP3HwRywXM82sbasGa8V9a3EM9Tq\nVP4Z6uFuUbJNotYcXaUYy51X3XVRQ9xgw4CBI72oirWiXAOtVrQwwNPAWvdEu3M5\nFIdjX7+3E2BBYY58dG3bWqcEUBIqx488gCarAgMBAAECgaBZk/9oVJZ/kYudwEB2\nS/uQIbuMnUzRRqZTyI/q+bg97h/p9VZCRE2YQyVZhmVpYQTKp2CBb9a+MFbyQkVH\ncWibYCY9s8riTQhUTrXGOtqesumWkTDdacbyuMjobme4WPX8L3xlX5spttpkZQfc\neC0hpwX8bKRUuQifHPAhjuYxcVWIOZk5OaprHxwoXtM0oSNPaGiPCM0fq4GmnF1n\n3Eg5AlEA4aB6F0pG5ajnycvWETz/WZpv/wkcO0UlbgSFlx2OD545CKYcZlbx22bl\nWvYHvkio1AAg03oFQfXNtcl6274s2WFEJw5v0UBk0VHGq2zeTDUCUQDbeqkepngF\njyuRSzfViuA3jpO/8zmFm6Fpr5eCNgqEf+uC7zF+dg9bnnfEA88+x8IjuioRvbx7\nkSMjiIijQUgo103vXadpPhBXFx7EadBDXwJQV0wtEQfXKJLSo/xvJhpQvk2H2cif\nmLsnQUsUmSSBS7+vV45V3K71QyurwCcDVfdtAyHNkaVblWrSneyH0a/iUHVW1jm6\nv97HY0ndsYQc+qUCUQC3Al24wAh+YjZq7bR97FIwIUQUH4TMYsxCKveDzPoSJ/RC\ndp7nmxwNQmMNYDvUVo8MaXQg3PwocQpC29tLfejknTtQJ+CrgePwKsgt8SmGswJQ\nVt10NCsGdK7ACTz1Asfcb4JQUYM/d14ofhJRHptROLE93gHx9He+JGq4ET74YQvd\nD8V0L923eLixsHh5I5t/1QEVwbpeGcDhb+j8LeVvV8w=\n-----END RSA PRIVATE KEY-----\n",
          "ksk_alg": 8,
          "ksk_keytag": 57949,
          "until": "2021-03-02T08:38:09.630312Z",
          "zsk": "-----BEGIN RSA PRIVATE KEY-----\nMIICXQIBAAKBgQDXaUmIPE734cR0Uxtc6wj11rhv4DdP6tnc0LTN7pus1ZdLCBUC\nln3HXKMKYptdyuHrkqs5bQQfl8A47/X21m+sYtJkxdHNDYDkPwrX+bEDgbRgZKKW\n0IMQ7lw0wtYyWlE1Zc4zfZvCmKFWnE24TBQQLcJ+iwtbBGH8IgrAA5N3FQIDAQAB\nAoGBAIozFGgBOTCzedSflQiSChefAIlWMmZlaAzRIY6VLO8/wWbz8nbMkjmbZ0a8\naK1OAo+ec5fOJz0VoM9mtEj+3nlvQoJBw1ubBy4o3yr6X8dOwyEqtH8Riciv9XlE\nDg6uQH8u52CErzYd7io9NVn+vQZEFdw1kwy9bHl6Zb+SwwWpAkEA69Dw7b2VC4aP\na/wr0/xME2hXb7qf2YsH3GreJHTH1D7fdQozKdw4o8tUFjKvOTy827N2X7PSp+cW\nXYzk7Pp7nwJBAOnZPx2KK58IqBdmRpSfdQmstbC9k9SWby1NxH7xerepdRr+Fvnr\nSVZo4JcIyWk1FVUHd9ZNIagIJZhE2tRWkMsCQDPX05/wtfu6sX1ECz6nkPITVmWx\n2cKx1iCXPg81vVjkGaxZebYSPEGGSg43Rl6HA94pLjUMC5vuKfSXLR0MVHECQEWu\n6ADccH02bihy4KtfDNgyL/4Xr9qUbVK5rskJGkFqbKv7dUtJ0pO+Mtau1p3UJKQu\n0oX4fAP/UXybX/4QQZsCQQCcym4PAXhtW5U1FmV/dGCMb8rufZt7bmHHPulrAIVv\n5Zse+HIV/u0c36RRHSRuW4MPICrHE7Uf5B7/7TcWp3nZ\n-----END RSA PRIVATE KEY-----\n",
          "zsk_alg": 8,
          "zsk_keytag": 15271
        },
        {
          "inception": "2020-12-02T10:45:48.279746Z",
          "ksk": "-----BEGIN RSA PRIVATE KEY-----\nMIIC7QIBAAKBoQCz4ZqM5581jG8dIfkXMiPgYtrc5Tp3fwG2Su4l4BmOtpWaOONv\nuk6WTZZHhRKpPmCsVHHu9EVpBvyx7iXssH5j8kkq2tq2Btz957QIG3K28DA2vXJm\nFRJ0tvjmxBXqqMHKHuJI88uduPbJDJ/R5fA+aVl6dBG8zkrikkQxRGhnzcnL3PP1\nX3BIvC8FH305KvGRRPT+kBKsngzOMjtl5qErAgMBAAECgaEAmKofJfkqaSMP5pS/\nuA0I39ZmU9WEgohbJqB/b8u7RSD25RXlCR0At5WPtpFdHiBfocJlk9ziz9lrO4OX\n0kKUcjTeHi3yM0yt4Bv28m6BNHpFvrdo31jOpSkvYzcip2LdYENMTxAi4NSsDDQg\nLjuxbKJskvHgwz73XXj9g6X0uiotTzuUnT0gWJvIDykeXnoru2U2YfYjsN4uSHJF\nPWYlwQJRAOgxqQv1pe7VSQ4sLAnwW3NsGPMHCmAbmcbsjxnPj8Wjf4L0ervHxebt\nnZOCaUlUxZm9X8GiONZAGMG2xPz6tuKYz9wE/6j+9jtFe25alaCLAlEAxlLnapw5\ne3oYElrw1MR1aNOwiSXJuhQ8wlM6EifuV9HA/Aq3AApOoKmwL3n9EqfxuZbFmuRA\nu4FB78tFckIyhqhxHNz9KNZR5ZkwUdWvdeECUBLk/6GWgsM1nfVGSOsiIP76e+lC\n2GhLtq7GTzrFdiiaDmVEqbwgHI2XJmx7fz/VYyMIkwM5xTBCFQGmcs83Q6yazMdV\nrMw+uyDFna60NlrTAlBnPVkCgnjZ8mD9jSG5YNvNygUoH+e3WjmW30RnlynXxXU0\nv08sUjFEKZFx5Yr8XzjSZ85OJ2wbL9pnPeXU6OjseFsJr3CKBad0Yh5pO1evgQJR\nAMFyXCvulXFDKMqV3ePut7pMGGTUl53qoEOYGPsokl+C2Ho7sOgR2wzNLpchYZNr\nS4eCZDPgcC+1JAVOUoDK8IyPbnQaZ0K3kGWxPpzC29xj\n-----END RSA PRIVATE KEY-----\n",
          "ksk_alg": 8,
          "ksk_keytag": 61079,
          "until": "2021-03-02T10:45:48.279414Z",
          "zsk": "-----BEGIN RSA PRIVATE KEY-----\nMIICXQIBAAKBgQDQCr6AbSI9hsy6WsAzZv87brsSG1NpbYnCuZTMIrCzfB2NUF43\nRZPqTgh6dV7EtjnXeq0MsvyCbwRBRXnmQ6MlHqGtovd0k0xEzGWf3V9WLST0J8PD\nCdG7sX3gsWRkVZm6buKfmHmdgBTdWUs4ig+x7p7pwVhV0HO7x0StEEgUxwIDAQAB\nAoGANs891TPrW25SLZ6PGHvALnZDzsdoOFRlgOnHq+hPyVmfp4VO7RzllUstrKWT\nbBveLUjion/dSrfY1SFqtiGHr1w7tzTW39kTEdca4lvUtSmt7//wrEV0GLsgHwnZ\nVVyCuH0PpRcSmYYVYrSsCEH9/mXxs8Fq0tsn+wMls7O1WWECQQDruuKG/X/tYmps\nm239lLH8VyDRqQmX3mdtz+uKI8J37a+emd7lOWmkqa6b2ep+sZPDEk8xR7ktSiDb\nAhyf85jvAkEA4e5dBtUG05ieO+XtzvZOdMiU4zdWSAtgIyqegXunnvulwddEFbw0\njwRzW5MYo0eTRfgaS0obMw8uZ0hN7zPRqQJBAOH1+ZCWTNta/FLxRqTNtTMCvcXb\nuANowFIl/U0kbBQTtcVdD6lAuICL2oEwiTQ6uj5CPcEqVFoSdZ4ZzyCQG+cCQDBv\ni54FWXtPgszQlFUEVPmQburvWB4F4kxnvKeBvQPGa1jNL5mBSbtHdvuw411N4PLl\nJ63wazhdDtOxmpOnhlECQQCfdp/ZOAKUalTUuqZLgIGwobDAmcOzXN/85WWlWLIx\nDf1j0nabGCBLJt6VB0oVHd9a7rC7oTcl3TjO3kP9Zhts\n-----END RSA PRIVATE KEY-----\n",
          "zsk_alg": 8,
          "zsk_keytag": 49225
        }
      ],
      "sha": "10ea56ad7be9d3e6e75be3a15ef0dfabe9facafba486d74914e7baf8fb36638e"
    }
    """.

run_pipes(Pipes) ->
    run_pipes(Pipes, []).

run_pipes(Pipes, Entries) ->
    Prepared = erldns_zone_pipeline:prepare(Pipes),
    CallOpts = #{zone_name => ~"", version => ~"", scope => zone},
    {Decoded, _} = erldns_zone_pipeline:run(Entries, CallOpts, Prepared),
    Decoded.

decode_records(Entries) ->
    erldns_zones:decode_records(Entries, #{zone_name => ~"example.com"}).

%% A decode/2 pipe that sends what it gets to the test
spy() ->
    Self = self(),
    fun(Entries, Opts) ->
        Self ! {spied, Entries, Opts},
        Entries
    end.

spied() ->
    receive
        {spied, Entries, Opts} -> {Entries, Opts}
    after 1000 -> ct:fail(spy_not_called)
    end.

%% The reason Fun raises, after checking that none of Secrets is in it or in its stacktrace
raised_without(Secrets, Fun) ->
    try Fun() of
        Result -> ct:fail({returned, Result})
    catch
        error:Reason:StackTrace ->
            Raised = term_to_binary({Reason, StackTrace}),
            [?assertEqual(nomatch, binary:match(Raised, Secret)) || Secret <- Secrets],
            Reason
    end.

spied_opts() ->
    {_, Opts} = spied(),
    Opts.

json_a(Name) ->
    #{~"name" => Name, ~"type" => ~"A", ~"ttl" => 60, ~"data" => #{~"ip" => ~"192.0.2.1"}}.

start_pipeline_worker(ZonesConfig) ->
    eventually(fun() -> undefined =:= whereis(erldns_zone_pipeline_worker) end),
    application:set_env(erldns, zones, ZonesConfig),
    {ok, _} = erldns_zone_pipeline_worker:start_link().

stop_pipeline_worker() ->
    gen_server:stop(erldns_zone_pipeline_worker).

%% An A record served everywhere, and a SAMPLE record in the given contexts
sample_zone(Contexts) ->
    Sample = #{
        ~"name" => ~"s.example.com",
        ~"type" => ~"SAMPLE",
        ~"ttl" => 60,
        ~"data" => #{~"dname" => ~"example.net"},
        ~"context" => Contexts
    },
    #{~"name" => ~"example.com", ~"records" => [json_a(~"a.example.com"), Sample]}.
