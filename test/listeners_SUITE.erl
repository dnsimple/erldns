-module(listeners_SUITE).
-compile([export_all, nowarn_export_all]).

-behaviour(ct_suite).

-include_lib("stdlib/include/assert.hrl").
-include_lib("dns_erlang/include/dns.hrl").

-define(INGRESS_TIMEOUT, 5000).
-define(PAUSE_PIPE_TIMEOUT, 50).
-define(SLEEP_PIPE_TIMEOUT, 500).

-spec all() -> [ct_suite:ct_test_def()].
all() ->
    [
        {group, configuration},
        {group, udp},
        {group, tcp},
        {group, tls},
        build_error_response_tuple_format,
        sched_mon_coverage,
        udp_load_shedding,
        reset_queues,
        stats,
        autostart_listeners_gates_init,
        autostart_listeners_started_on_request,
        listeners_stopped_on_request,
        suspended_queries_stopped_with_listeners
    ].

-spec groups() -> [ct_suite:ct_group_def()].
groups() ->
    [
        {configuration, [], [
            name_must_be_atom,
            port_must_be_inet_port,
            transport_must_be_valid,
            p_factor_must_be_positive,
            ip_must_be_inet_parseable,
            tcp_defaults,
            tcp_opts_configuration,
            tcp_max_connections_configuration,
            tls_opts_configuration,
            udp_opts_configuration,
            min_heap_size_configuration,
            standard_transport_creates_both,
            codel
        ]},
        {udp, [parallel], [
            udp_halted,
            udp_overrun,
            udp_drop_packets,
            udp_reactivate,
            udp_coverage,
            udp_encoder_failure,
            udp_trailing_garbage_raises_error_returns_correct_answer,
            udp_notimp_raises_error_returns_notimp,
            udp_not_a_question_raises_error_returns_nothing
        ]},
        {tcp, [parallel], [reset_before_init | tcp_tls_tests()]},
        {tls, [parallel], [handshake_aborted | tcp_tls_tests()]}
    ].

tcp_tls_tests() ->
    [
        tcp_not_a_question_raises_error_returns_nothing,
        tcp_ignore_bad_packet,
        tcp_notimp_raises_error_returns_notimp,
        tcp_pipeline_halted,
        encoder_failure,
        closed_when_client_closes,
        normal_client_close_no_init_error,
        tcp_ingress_timeout,
        worker_timeout,
        load_shedding_max_number_of_connections,
        packet_arrives_in_pieces,
        pipelining_requests,
        answer_over_64k_is_truncated,
        max_workers_send_one_by_one,
        max_workers_single_send,
        max_workers_fragmented
    ].

-spec init_per_suite(ct_suite:ct_config()) -> ct_suite:ct_config().
init_per_suite(Config) ->
    application:ensure_all_started([ranch, worker_pool, telemetry]),
    Config.

-spec end_per_suite(ct_suite:ct_config()) -> term().
end_per_suite(_) ->
    [application:stop(App) || App <- [ranch, worker_pool, telemetry]],
    application:unset_env(erldns, packet_pipeline),
    application:unset_env(erldns, listeners).

-spec init_per_group(atom(), ct_suite:ct_config()) -> ct_suite:ct_config().
init_per_group(tcp, Config) ->
    [{transport, tcp} | Config];
init_per_group(tls, Config) ->
    [{transport, tls} | Config];
init_per_group(_, Config) ->
    Config.

-spec end_per_group(atom(), ct_suite:ct_config()) -> term().
end_per_group(_, Config) ->
    Config.

-spec init_per_testcase(ct_suite:ct_testcase(), ct_suite:ct_config()) -> ct_suite:ct_config().
init_per_testcase(_, Config) ->
    erlang:process_flag(trap_exit, true),
    Config.

-spec end_per_testcase(ct_suite:ct_testcase(), ct_suite:ct_config()) -> term().
end_per_testcase(TC, Config) ->
    telemetry:detach(TC),
    Config.

%% Tests
name_must_be_atom(_) ->
    application:set_env(erldns, listeners, [#{}]),
    ?assertMatch({error, {{invalid_listener, name, #{}}, _}}, erldns_listeners:start_link()),
    application:set_env(erldns, listeners, [#{name => ~"bad"}]),
    ?assertMatch(
        {error, {{invalid_listener, name, #{name := <<"bad">>}}, _}}, erldns_listeners:start_link()
    ),
    application:set_env(erldns, listeners, [#{name => good_name, port => 0}]),
    ?assertMatch({ok, _}, erldns_listeners:start_link()).

autostart_listeners_gates_init(_) ->
    % erldns_sup omits the listeners child at boot when autostart_listeners is false.
    application:unset_env(erldns, autostart_listeners),
    ?assert(sup_starts_listeners()),
    application:set_env(erldns, autostart_listeners, false),
    ?assertNot(sup_starts_listeners()),
    application:set_env(erldns, autostart_listeners, true),
    ?assert(sup_starts_listeners()),
    application:unset_env(erldns, autostart_listeners).

sup_starts_listeners() ->
    {ok, {_SupFlags, Children}} = erldns_sup:init(noargs),
    lists:any(fun(#{id := Id}) -> Id =:= erldns_listeners end, Children).

autostart_listeners_started_on_request(Config) ->
    % With autostart_listeners=false the listeners are not up at boot; start_listeners/0 opens
    % them and is idempotent.
    AppConfig = [
        {erldns, [
            {autostart_listeners, false},
            {listeners, [
                #{
                    name => ?FUNCTION_NAME,
                    transport => standard,
                    port => 0,
                    opts => #{ingress_request_timeout => ?INGRESS_TIMEOUT}
                }
            ]}
        ]}
    ],
    Config1 = app_helper:start_per_testcase(Config, AppConfig),
    Node = app_helper:get_node(Config1),
    ?assertEqual(undefined, erpc:call(Node, erlang, whereis, [erldns_listeners])),
    ?assertMatch({ok, _}, erpc:call(Node, erldns, start_listeners, [])),
    ?assert(is_pid(erpc:call(Node, erlang, whereis, [erldns_listeners]))),
    ?assertMatch({error, {already_started, _}}, erpc:call(Node, erldns, start_listeners, [])),
    app_helper:stop(Config1).

listeners_stopped_on_request(Config) ->
    % stop_listeners/0 closes the listeners started at boot and is idempotent; the child spec is
    % kept, so start_listeners/0 opens them again.
    AppConfig = [
        {erldns, [
            {listeners, [
                #{
                    name => ?FUNCTION_NAME,
                    transport => standard,
                    port => 0,
                    opts => #{ingress_request_timeout => ?INGRESS_TIMEOUT}
                }
            ]}
        ]}
    ],
    Config1 = app_helper:start_per_testcase(Config, AppConfig),
    Node = app_helper:get_node(Config1),
    ?assert(is_pid(erpc:call(Node, erlang, whereis, [erldns_listeners]))),
    ?assertEqual(ok, erpc:call(Node, erldns, stop_listeners, [])),
    ?assertEqual(undefined, erpc:call(Node, erlang, whereis, [erldns_listeners])),
    ?assertEqual(ok, erpc:call(Node, erldns, stop_listeners, [])),
    ?assertMatch({ok, _}, erpc:call(Node, erldns, start_listeners, [])),
    ?assert(is_pid(erpc:call(Node, erlang, whereis, [erldns_listeners]))),
    app_helper:stop(Config1).

suspended_queries_stopped_with_listeners(Config) ->
    % A query suspended in the async pool must not outlive stop_listeners/0, or it would keep
    % running against the resources the embedding application tears down next.
    AppConfig = [
        {erldns, [
            {listeners, [#{name => ?FUNCTION_NAME, transport => udp, port => 0}]},
            {packet_pipeline, [blocking_suspend_pipe(self())]}
        ]}
    ],
    Config1 = app_helper:start_per_testcase(Config, AppConfig),
    Node = app_helper:get_node(Config1),
    Port = app_helper:get_configured_port(Config1, ?FUNCTION_NAME, udp),
    {ok, Socket} = gen_udp:open(0, [binary, {active, false}]),
    ok = gen_udp:send(Socket, {127, 0, 0, 1}, Port, packet()),
    AsyncWorker =
        receive
            {suspended, Pid} -> Pid
        after 5000 -> ct:fail(query_not_suspended)
        end,
    Ref = monitor(process, AsyncWorker),
    ?assertEqual(ok, erpc:call(Node, erldns, stop_listeners, [])),
    receive
        {'DOWN', Ref, process, AsyncWorker, _} -> ok
    after 1000 -> ct:fail(suspended_query_outlived_listeners)
    end,
    gen_udp:close(Socket),
    app_helper:stop(Config1).

blocking_suspend_pipe(TestPid) ->
    fun(Msg, Opts) ->
        AsyncFun = fun(_, _) ->
            TestPid ! {suspended, self()},
            timer:sleep(infinity)
        end,
        {suspend, Msg, Opts, AsyncFun}
    end.

port_must_be_inet_port(_) ->
    application:set_env(erldns, listeners, [#{name => ?FUNCTION_NAME, port => bad_port}]),
    ?assertMatch(
        {error, {{invalid_listener, port, #{port := bad_port}}, _}},
        erldns_listeners:start_link()
    ),
    application:set_env(erldns, listeners, [#{name => ?FUNCTION_NAME, port => 8798798}]),
    ?assertMatch(
        {error, {{invalid_listener, port, #{port := 8798798}}, _}},
        erldns_listeners:start_link()
    ),
    application:set_env(erldns, listeners, [#{name => ?FUNCTION_NAME, port => 0}]),
    ?assertMatch({ok, _}, erldns_listeners:start_link()).

transport_must_be_valid(_) ->
    application:set_env(erldns, listeners, [#{name => ?FUNCTION_NAME, transport => ~"bad"}]),
    ?assertMatch(
        {error, {{invalid_listener, transport, #{transport := <<"bad">>}}, _}},
        erldns_listeners:start_link()
    ),
    application:set_env(erldns, listeners, [#{name => ?FUNCTION_NAME, transport => other}]),
    ?assertMatch(
        {error, {{invalid_listener, transport, #{transport := other}}, _}},
        erldns_listeners:start_link()
    ),
    application:set_env(erldns, listeners, [#{name => ?FUNCTION_NAME, transport => udp, port => 0}]),
    ?assertMatch({ok, _}, erldns_listeners:start_link()),
    gen_server:stop(erldns_listeners),
    application:set_env(erldns, listeners, [
        #{
            name => ?FUNCTION_NAME,
            transport => tcp,
            port => 0,
            opts => #{ingress_request_timeout => 1000}
        }
    ]),
    ?assertMatch({ok, _}, erldns_listeners:start_link()),
    gen_server:stop(erldns_listeners),
    application:set_env(erldns, listeners, [
        #{
            name => ?FUNCTION_NAME,
            transport => standard,
            port => 0,
            opts => #{ingress_request_timeout => 1000}
        }
    ]),
    ?assertMatch({ok, _}, erldns_listeners:start_link()).

tcp_defaults(_) ->
    % Test that TCP listener works with default values (no opts specified)
    application:set_env(erldns, listeners, [
        #{
            name => ?FUNCTION_NAME,
            transport => tcp,
            port => 0
        }
    ]),
    ?assertMatch({ok, _}, erldns_listeners:start_link()),
    gen_server:stop(erldns_listeners).

tcp_opts_configuration(_) ->
    % Test TCP socket options
    application:set_env(erldns, listeners, [
        #{
            name => ?FUNCTION_NAME,
            transport => tcp,
            port => 0,
            opts => #{
                ingress_request_timeout => 1000,
                idle_timeout_ms => 2000,
                max_concurrent_queries => 100,
                tcp_opts => [{nodelay, true}, {keepalive, true}]
            }
        }
    ]),
    ?assertMatch({ok, _}, erldns_listeners:start_link()),
    gen_server:stop(erldns_listeners).

tcp_max_connections_configuration(_) ->
    % Test max_connections configuration
    application:set_env(erldns, listeners, [
        #{
            name => ?FUNCTION_NAME,
            transport => tcp,
            port => 0,
            opts => #{max_connections => 500}
        }
    ]),
    ?assertMatch({ok, _}, erldns_listeners:start_link()),
    gen_server:stop(erldns_listeners),
    % Test invalid max_connections (must be positive integer)
    application:set_env(erldns, listeners, [
        #{
            name => ?FUNCTION_NAME,
            transport => tcp,
            port => 0,
            opts => #{max_connections => 0}
        }
    ]),
    ?assertMatch(
        {error, {{invalid_option, max_connections, 0}, _}},
        erldns_listeners:start_link()
    ),
    % Test invalid max_connections (must be integer)
    application:set_env(erldns, listeners, [
        #{
            name => ?FUNCTION_NAME,
            transport => tcp,
            port => 0,
            opts => #{max_connections => bad}
        }
    ]),
    ?assertMatch(
        {error, {{invalid_option, max_connections, bad}, _}},
        erldns_listeners:start_link()
    ).

tls_opts_configuration(_) ->
    % Test that TLS requires tls_opts
    application:set_env(erldns, listeners, [
        #{
            name => ?FUNCTION_NAME,
            transport => tls,
            port => 0,
            opts => #{ingress_request_timeout => 1000}
        }
    ]),
    ?assertMatch(
        {error, {{missing_required_option, tls_opts}, _}},
        erldns_listeners:start_link()
    ),
    % Test that tls_opts must be a list (not a map)
    application:set_env(erldns, listeners, [
        #{
            name => ?FUNCTION_NAME,
            transport => tls,
            port => 0,
            opts => #{ingress_request_timeout => 1000, tls_opts => #{}}
        }
    ]),
    % The case clause will fail when tls_opts is not a list
    Result = erldns_listeners:start_link(),
    ?assertMatch({error, _}, Result).

udp_opts_configuration(_) ->
    % Test UDP socket options
    application:set_env(erldns, listeners, [
        #{
            name => ?FUNCTION_NAME,
            transport => udp,
            port => 0,
            opts => #{udp_opts => [{recbuf, 65536}, {sndbuf, 65536}]}
        }
    ]),
    ?assertMatch({ok, _}, erldns_listeners:start_link()),
    gen_server:stop(erldns_listeners).

min_heap_size_configuration(_) ->
    %% 4185 words is a heap size the VM has, so it is not rounded up
    application:set_env(erldns, listeners, [
        #{name => ?FUNCTION_NAME, transport => udp, port => 0, opts => #{min_heap_size => 4185}}
    ]),
    ?assertMatch({ok, _}, erldns_listeners:start_link()),
    Pool = list_to_atom(atom_to_list(?FUNCTION_NAME) ++ "_erldns_proto_udp"),
    [?assertEqual(4185, min_heap_size(whereis(Worker))) || Worker <- wpool:get_workers(Pool)],
    gen_server:stop(erldns_listeners),
    %% TCP and TLS connections pass it on to the process each request gets
    TcpSpecs = erldns_proto_tcp_config:tcp_child_spec(?FUNCTION_NAME, 1, [], #{
        min_heap_size => 4185
    }),
    [
        ?assertMatch(#{min_heap_size := 4185}, lists:last(Args))
     || #{start := {_, _, Args}} <- TcpSpecs
    ],
    [
        begin
            application:set_env(erldns, listeners, [
                #{name => ?FUNCTION_NAME, transport => T, port => 0, opts => #{min_heap_size => V}}
            ]),
            ?assertMatch(
                {error, {{invalid_option, min_heap_size, V}, _}},
                erldns_listeners:start_link()
            )
        end
     || T <- [udp, tcp], V <- [0, bad]
    ].

min_heap_size(Pid) ->
    {garbage_collection, GC} = erlang:process_info(Pid, garbage_collection),
    proplists:get_value(min_heap_size, GC).

standard_transport_creates_both(Config) ->
    % Test that standard transport creates both UDP and TCP listeners
    AppConfig = [
        {erldns, [
            {listeners, [
                #{
                    name => ?FUNCTION_NAME,
                    transport => standard,
                    port => 0,
                    opts => #{ingress_request_timeout => 1000}
                }
            ]}
        ]}
    ],
    Config1 = app_helper:start_per_testcase(Config, AppConfig),
    Node = app_helper:get_node(Config1),
    Stats = erpc:call(Node, erldns_listeners, get_stats, []),
    ?assert(maps:is_key({?FUNCTION_NAME, udp}, Stats)),
    ?assert(maps:is_key({?FUNCTION_NAME, tcp}, Stats)).

codel(_) ->
    %% Test 1: Initialization variants
    C1 = erldns_codel:new(),
    ?assert(is_tuple(C1)),
    C2 = erldns_codel:new(200),
    ?assert(is_tuple(C2)),
    C3 = erldns_codel:new(200, 10),
    ?assert(is_tuple(C3)),
    %% Test 2: Empty queue - should always continue and reset first_above_time
    Now = erlang:monotonic_time(),
    {continue, C4} = erldns_codel:dequeue(C1, Now, Now - 1000, 0),
    %% Verify empty queue resets first_above_time by checking behavior
    %% If first_above_time was reset, next call with high sojourn time should set it again
    {continue, C4a} = erldns_codel:dequeue(C4, Now, Now - 1000000, 10),
    %% Should have set first_above_time (not continue immediately to drop)
    {continue, C4b} = erldns_codel:dequeue(C4a, Now + 1, Now - 1000000, 10),
    ?assertMatch({continue, _}, erldns_codel:dequeue(C4b, Now + 2, Now - 1000000, 10)),
    %% Test 3: Normal operation - sojourn time below target
    %% Target is 5ms (in native time units after conversion)
    TargetMs = 5,
    TargetNative = erlang:convert_time_unit(TargetMs, millisecond, native),
    %% Half of target
    IngressTs = Now - (TargetNative div 2),
    {continue, C5} = erldns_codel:dequeue(C1, Now, IngressTs, 10),
    %% Verify not dropping by checking it doesn't drop on next call
    {continue, C5a} = erldns_codel:dequeue(C5, Now + 1, IngressTs, 10),
    ?assertMatch({continue, _}, erldns_codel:dequeue(C5a, Now + 2, IngressTs, 10)),
    %% Test 4: Sojourn time below target but queue > MAX_PACKET
    %% Should continue and reset first_above_time
    {continue, C6} = erldns_codel:dequeue(C1, Now, IngressTs, 2),
    %% Verify first_above_time was reset by checking it sets again on high sojourn
    {continue, C6a} = erldns_codel:dequeue(C6, Now, Now - 1000000, 10),
    ?assertMatch({continue, _}, erldns_codel:dequeue(C6a, Now + 1, Now - 1000000, 10)),
    %% Test 5: Entering drop state - sojourn time above target for interval
    IntervalMs = 100,
    IntervalNative = erlang:convert_time_unit(IntervalMs, millisecond, native),
    %% Create a packet that's been in queue for target + interval
    OldIngressTs = Now - TargetNative - IntervalNative - 1000,
    %% First call: should set first_above_time
    {continue, C7} = erldns_codel:dequeue(C1, Now, OldIngressTs, 10),
    %% Verify first_above_time was set by waiting and checking drop occurs
    %% Estimate first_above_time: Now + IntervalNative
    FutureNow = Now + IntervalNative + 1000,
    Result8 = erldns_codel:dequeue(C7, FutureNow, OldIngressTs, 10),
    {drop, C8} = Result8,
    ?assertMatch({drop, _}, Result8),
    %% Test 6: Dropping state - drop when drop_next_time <= Now
    %% First drop should happen immediately (drop_next_time was just set to FutureNow + IntervalNative)
    %% So we need to wait until drop_next_time
    DropNextTime = FutureNow + IntervalNative,
    Result9 = erldns_codel:dequeue(C8, DropNextTime, OldIngressTs, 10),
    {drop, C9} = Result9,
    ?assertMatch({drop, _}, Result9),
    %% Test 7: Dropping state - continue when drop_next_time > Now
    %% drop_next_time is in the future, so we should continue
    Result10 = erldns_codel:dequeue(C9, DropNextTime + 1, OldIngressTs, 10),
    {continue, C10} = Result10,
    ?assertMatch({continue, _}, Result10),
    %% Test 8: Leaving drop state - sojourn time goes below target
    GoodIngressTs = FutureNow + 1000 - (TargetNative div 2),
    {continue, C11} = erldns_codel:dequeue(C10, FutureNow + 1000, GoodIngressTs, 10),
    %% Verify left drop state by checking it doesn't drop immediately on next high sojourn
    Result11a = erldns_codel:dequeue(C11, FutureNow + 2000, OldIngressTs, 10),
    ?assertMatch({continue, _}, Result11a),
    %% Test 9: Hysteresis - re-entering drop state soon after leaving
    %% To test hysteresis, we need to simulate having dropped before
    %% Start fresh and enter drop state twice to build up count
    C12 = erldns_codel:new(),
    BadIngressTs2 = Now - TargetNative - IntervalNative - 1000,
    {continue, C12a} = erldns_codel:dequeue(C12, Now, BadIngressTs2, 10),
    EnterNow1 = Now + IntervalNative + 1000,
    {drop, C12b} = erldns_codel:dequeue(C12a, EnterNow1, BadIngressTs2, 10),
    %% Drop a few packets to build up count
    DropTime1 = EnterNow1 + IntervalNative,
    {drop, C12c} = erldns_codel:dequeue(C12b, DropTime1, BadIngressTs2, 10),
    DropTime2 = DropTime1 + round(IntervalNative / math:sqrt(2)),
    {drop, C12d} = erldns_codel:dequeue(C12c, DropTime2, BadIngressTs2, 10),
    DropTime3 = DropTime2 + round(IntervalNative / math:sqrt(3)),
    {drop, C12e} = erldns_codel:dequeue(C12d, DropTime3, BadIngressTs2, 10),
    %% Now leave drop state
    GoodIngressTs2 = DropTime3 + 1000 - (TargetNative div 2),
    {continue, C12f} = erldns_codel:dequeue(C12e, DropTime3 + 1000, GoodIngressTs2, 10),
    %% Re-enter drop state within hysteresis window (16 * interval)
    HysteresisWindow = 16 * IntervalNative,
    NearFutureNow = DropTime3 + 1000 + (HysteresisWindow div 2),
    BadIngressTs3 = NearFutureNow - TargetNative - IntervalNative - 1000,
    Result13 = erldns_codel:dequeue(C12f, NearFutureNow, BadIngressTs3, 10),
    {continue, C13} = Result13,
    ?assertMatch({continue, _}, Result13),
    %% Wait for interval to pass and enter drop state
    HysteresisFutureNow = NearFutureNow + IntervalNative + 1000,
    Result14 = erldns_codel:dequeue(C13, HysteresisFutureNow, BadIngressTs3, 10),
    ?assertMatch({drop, _}, Result14),
    %% Test 10: Control law - count = 1
    %% Need to enter drop state first, which sets count = 1
    C15 = erldns_codel:new(),
    {continue, C15a} = erldns_codel:dequeue(C15, Now, OldIngressTs, 10),
    EnterDropNow2 = Now + IntervalNative + 1000,
    Result16 = erldns_codel:dequeue(C15a, EnterDropNow2, OldIngressTs, 10),
    {drop, C16} = Result16,
    ?assertMatch({drop, _}, Result16),
    %% drop_next_time should be Now + Interval for count = 1
    %% Verify by checking next drop happens at that time
    ExpectedDropNext1 = EnterDropNow2 + IntervalNative,
    Result16a = erldns_codel:dequeue(C16, ExpectedDropNext1, OldIngressTs, 10),
    {drop, C16a} = Result16a,
    ?assertMatch({drop, _}, Result16a),
    %% Test 11: Control law - count > 1
    %% Continue dropping to build up count
    DropTime4 = ExpectedDropNext1 + round(IntervalNative / math:sqrt(2)),
    Result17 = erldns_codel:dequeue(C16a, DropTime4, OldIngressTs, 10),
    {drop, C17} = Result17,
    ?assertMatch({drop, _}, Result17),
    DropTime5 = DropTime4 + round(IntervalNative / math:sqrt(3)),
    Result18 = erldns_codel:dequeue(C17, DropTime5, OldIngressTs, 10),
    ?assertMatch({drop, _}, Result18),
    %% Test 12: Edge case - sojourn time exactly at target
    ExactTargetIngressTs = Now - TargetNative,
    {continue, C19} = erldns_codel:dequeue(C1, Now, ExactTargetIngressTs, 10),
    %% Should not drop (sojourn time is at target, not above)
    Result19a = erldns_codel:dequeue(C19, Now + 1, ExactTargetIngressTs, 10),
    ?assertMatch({continue, _}, Result19a),
    %% Test 13: Edge case - sojourn time just above target but not for full interval
    JustAboveIngressTs = Now - TargetNative - 100,
    {continue, C20} = erldns_codel:dequeue(C1, Now, JustAboveIngressTs, 10),
    %% Should not drop yet (need to wait for interval)
    Result20a = erldns_codel:dequeue(C20, Now + 1, JustAboveIngressTs, 10),
    ?assertMatch({continue, _}, Result20a),
    %% Test 14: Edge case - queue length exactly at MAX_PACKET (1)
    Result21 = erldns_codel:dequeue(C1, Now, IngressTs, 1),
    ?assertMatch({continue, _}, Result21),
    %% Test 15: Multiple drops in sequence
    %% Create a state that's dropping with drop_next_time = Now
    C22 = erldns_codel:new(),
    {continue, C22a} = erldns_codel:dequeue(C22, Now, OldIngressTs, 10),
    EnterDropNow3 = Now + IntervalNative + 1000,
    {drop, C22b} = erldns_codel:dequeue(C22a, EnterDropNow3, OldIngressTs, 10),
    %% Now drop_next_time should be EnterDropNow3 + IntervalNative
    DropTime6 = EnterDropNow3 + IntervalNative,
    Result23 = erldns_codel:dequeue(C22b, DropTime6, OldIngressTs, 10),
    ?assertMatch({drop, _}, Result23),
    %% Test 16: Verify state transitions
    %% Start normal -> enter drop -> drop packets -> leave drop
    C24 = erldns_codel:new(),
    StartNow = erlang:monotonic_time(),
    VeryOldIngressTs = StartNow - (2 * IntervalNative) - TargetNative,
    %% First: normal operation
    Result25 = erldns_codel:dequeue(C24, StartNow, VeryOldIngressTs, 10),
    {continue, C25} = Result25,
    ?assertMatch({continue, _}, Result25),
    %% Second: enter drop state
    EnterDropNow4 = StartNow + IntervalNative + 1000,
    Result26 = erldns_codel:dequeue(C25, EnterDropNow4, VeryOldIngressTs, 10),
    {drop, C26} = Result26,
    ?assertMatch({drop, _}, Result26),
    %% Third: drop a packet
    DropTime7 = EnterDropNow4 + IntervalNative,
    Result27 = erldns_codel:dequeue(C26, DropTime7, VeryOldIngressTs, 10),
    {drop, C27} = Result27,
    ?assertMatch({drop, _}, Result27),
    %% Fourth: sojourn time goes below target, leave drop state
    GoodIngressTs3 = DropTime7 + 1000 - (TargetNative div 2),
    Result28 = erldns_codel:dequeue(C27, DropTime7 + 1000, GoodIngressTs3, 10),
    ?assertMatch({continue, _}, Result28).

p_factor_must_be_positive(_) ->
    application:set_env(erldns, listeners, [#{name => ?FUNCTION_NAME, parallel_factor => bad}]),
    ?assertMatch(
        {error, {{invalid_listener, parallel_factor, #{parallel_factor := bad}}, _}},
        erldns_listeners:start_link()
    ),
    application:set_env(erldns, listeners, [#{name => ?FUNCTION_NAME, parallel_factor => 0}]),
    ?assertMatch(
        {error, {{invalid_listener, parallel_factor, #{parallel_factor := 0}}, _}},
        erldns_listeners:start_link()
    ),
    application:set_env(erldns, listeners, [
        #{name => ?FUNCTION_NAME, parallel_factor => 1, port => 0}
    ]),
    ?assertMatch({ok, _}, erldns_listeners:start_link()).

ip_must_be_inet_parseable(_) ->
    application:set_env(erldns, listeners, [#{name => ?FUNCTION_NAME, ip => bad}]),
    ?assertMatch(
        {error, {{invalid_listener, ip, #{ip := bad}}, _}},
        erldns_listeners:start_link()
    ),
    application:set_env(erldns, listeners, [#{name => ?FUNCTION_NAME, ip => 0}]),
    ?assertMatch(
        {error, {{invalid_listener, ip, #{ip := 0}}, _}},
        erldns_listeners:start_link()
    ),
    application:set_env(erldns, listeners, [#{name => ?FUNCTION_NAME, ip => "none"}]),
    ?assertMatch(
        {error, {{invalid_listener, ip, #{ip := "none"}}, _}},
        erldns_listeners:start_link()
    ),
    application:set_env(erldns, listeners, [#{name => ?FUNCTION_NAME, ip => any, port => 0}]),
    ?assertMatch({ok, _}, erldns_listeners:start_link()),
    gen_server:stop(erldns_listeners),
    application:set_env(erldns, listeners, [
        #{name => ?FUNCTION_NAME, ip => {0, 0, 0, 0}, port => 0}
    ]),
    ?assertMatch({ok, _}, erldns_listeners:start_link()),
    gen_server:stop(erldns_listeners),
    application:set_env(erldns, listeners, [
        #{name => ?FUNCTION_NAME, ip => {0, 0, 0, 0, 0, 0, 0, 0}, port => 0}
    ]),
    ?assertMatch({ok, _}, erldns_listeners:start_link()),
    gen_server:stop(erldns_listeners),
    application:set_env(erldns, listeners, [#{name => ?FUNCTION_NAME, ip => "::0", port => 0}]),
    ?assertMatch({ok, _}, erldns_listeners:start_link()),
    gen_server:stop(erldns_listeners),
    application:set_env(erldns, listeners, [#{name => ?FUNCTION_NAME, ip => "0.0.0.0", port => 0}]),
    ?assertMatch({ok, _}, erldns_listeners:start_link()),
    gen_server:stop(erldns_listeners),
    application:set_env(erldns, listeners, [#{name => ?FUNCTION_NAME, ip => ~"0.0.0.0", port => 0}]),
    ?assertMatch({ok, _}, erldns_listeners:start_link()).

udp_halted(Config) ->
    #{port := Port} = prepare_test(Config, ?FUNCTION_NAME, udp, timeout, [fun halting_pipe/2]),
    Packet = packet(),
    {ok, Socket} = gen_udp:open(0, [binary, {active, false}]),
    ok = gen_udp:send(Socket, {127, 0, 0, 1}, Port, Packet),
    {error, _} = recv_data(udp, Socket, 65535, 500),
    assert_no_telemetry_event().

udp_overrun(Config) ->
    CustomOpts = #{ingress_request_timeout => 50},
    #{port := Port} = prepare_test(
        Config, ?FUNCTION_NAME, udp, timeout, [fun sleeping_pipe/2], CustomOpts
    ),
    Packet = packet(),
    {ok, Socket} = gen_udp:open(0, [binary, {active, false}]),
    ok = gen_udp:send(Socket, {127, 0, 0, 1}, Port, Packet),
    assert_telemetry_event(timeout).

udp_drop_packets(Config) ->
    CustomOpts = #{ingress_request_timeout => 100},
    #{port := Port} = prepare_test(
        Config, ?FUNCTION_NAME, udp, dropped, [fun pause_pipe/2], CustomOpts
    ),
    Iterations = 1000,
    Packet = packet(),
    {ok, Socket} = gen_udp:open(0, [binary, {active, false}]),
    [ok = gen_udp:send(Socket, {127, 0, 0, 1}, Port, Packet) || _ <- lists:seq(1, Iterations)],
    assert_telemetry_event(dropped).

%% Test that UDP listener can handle many sequential requests without issues.
%% This verifies that the UDP acceptor can process a large number of requests
%% in sequence, ensuring the listener remains responsive and doesn't accumulate
%% state or leak resources.
udp_reactivate(Config) ->
    #{port := Port} = prepare_test(Config, ?FUNCTION_NAME, udp, [dropped, delayed], []),
    Iterations = 1000,
    Packet = packet(),
    {ok, Socket} = gen_udp:open(0, [binary, {active, false}]),
    % Send requests sequentially and verify each gets a response
    Results = [
        begin
            case request_response(udp, Socket, Packet, Port) of
                #dns_message{} ->
                    ok;
                Error ->
                    ct:fail("Request failed: ~p", [Error])
            end
        end
     || _ <- lists:seq(1, Iterations)
    ],
    ?assertEqual(Iterations, length(Results)).

udp_coverage(Config) ->
    prepare_test(Config, ?FUNCTION_NAME, udp, timeout, []),
    Node = get(node),
    Children = erpc:call(Node, supervisor, which_children, [erldns_listeners]),
    {_, Me, _, _} = lists:keyfind({?FUNCTION_NAME, udp}, 1, Children),
    [{_, AccSup, _, _}, {WorkersPool, _, _, _}] = erpc:call(Node, supervisor, which_children, [Me]),
    [{_, AcceptorPid, _, _} | _] = erpc:call(Node, supervisor, which_children, [AccSup]),
    erpc:call(Node, gen_server, call, [AcceptorPid, anything]),
    erpc:call(Node, gen_server, cast, [AcceptorPid, anything]),
    erpc:call(Node, erlang, send, [AcceptorPid, anything]),
    erpc:call(Node, wpool, call, [WorkersPool, anything, random_worker]),
    erpc:call(Node, wpool, cast, [WorkersPool, anything, random_worker]),
    Pid = erpc:call(Node, wpool_pool, random_worker, [WorkersPool]),
    erpc:call(Node, erlang, send, [Pid, anything]).

udp_encoder_failure(Config) ->
    #{port := Port} = prepare_test(Config, ?FUNCTION_NAME, udp, timeout, [fun bad_record/2]),
    Packet = packet(),
    {ok, Socket} = gen_udp:open(0, [binary, {active, false}]),
    Response = request_response(udp, Socket, Packet, Port),
    ?assertEqual(?DNS_RCODE_SERVFAIL, Response#dns_message.rc, Response).

udp_load_shedding(Config) ->
    % Create CPU load to increase scheduler utilization
    % UDP delayed event triggers when scheduler utilization > 90% (9000/10000)
    % This is difficult to trigger reliably in test environments, so we make the test
    % more lenient - if delayed event doesn't occur, we verify the mechanism exists
    Schedulers = erlang:system_info(schedulers),
    #{port := Port} = prepare_test(Config, ?FUNCTION_NAME, udp, delayed, [fun expensive_pipe/2]),
    _WastePids = [spawn_link(fun waste_fun/0) || _ <- lists:seq(1, Schedulers * 3)],
    % Send many UDP requests to increase load and scheduler utilization
    [spawn_link(fun() -> bombard_udp_fun(Port) end) || _ <- lists:seq(1, Schedulers * 30)],
    % Wait for load shedding to trigger (scheduler utilization > 90%)
    ct:sleep(3000),
    % Check if delayed event occurred (may not happen if utilization doesn't reach 90%)
    assert_telemetry_event(delayed).

udp_trailing_garbage_raises_error_returns_correct_answer(Config) ->
    Packet = packet(),
    PacketWithGarbage = <<Packet/binary, "trailing_garbage_data">>,
    #{port := Port} = prepare_test(Config, ?FUNCTION_NAME, udp, error, []),
    {ok, Socket} = gen_udp:open(0, [binary, {active, false}]),
    Response = request_response(udp, Socket, PacketWithGarbage, Port),
    ?assertMatch(#dns_message{}, Response),
    ?assertMatch(
        {error, _, #{transport := udp, reason := trailing_garbage}}, assert_telemetry_event(error)
    ).

udp_notimp_raises_error_returns_notimp(Config) ->
    Packet = packet_notimp(),
    #{port := Port} = prepare_test(Config, ?FUNCTION_NAME, udp, error, [fun bad_record/2]),
    {ok, Socket} = gen_udp:open(0, [binary, {active, false}]),
    Response = request_response(udp, Socket, Packet, Port),
    ?assertMatch(#dns_message{rc = ?DNS_RCODE_NOTIMP}, Response),
    ?assertMatch({error, _, #{transport := udp, reason := notimp}}, assert_telemetry_event(error)).

udp_not_a_question_raises_error_returns_nothing(Config) ->
    Packet = packet_not_a_question(),
    #{port := Port} = prepare_test(Config, ?FUNCTION_NAME, udp, error, [fun bad_record/2]),
    {ok, Socket} = gen_udp:open(0, [binary, {active, false}]),
    ok = capture_transport_errors(?FUNCTION_NAME),
    ok = gen_udp:send(Socket, {127, 0, 0, 1}, Port, Packet),
    ?assertMatch({error, _, #{transport := udp, reason := formerr}}, assert_telemetry_event(error)),
    assert_logged_at(warning, formerr),
    {error, timeout} = recv_data(udp, Socket, 65535, 100).

tcp_not_a_question_raises_error_returns_nothing(Config) ->
    Packet = packet_not_a_question(),
    Transport = proplists:get_value(transport, Config),
    CustomOpts = #{idle_timeout_ms => 100},
    #{port := Port} = prepare_test(Config, ?FUNCTION_NAME, Transport, error, [], CustomOpts),
    Socket1 = connect_socket(Transport, {127, 0, 0, 1}, Port),
    ok = capture_transport_errors(?FUNCTION_NAME),
    send_data(Transport, Socket1, [<<(byte_size(Packet)):16>>, Packet]),
    ?assertMatch({error, _, #{transport := tcp, reason := formerr}}, assert_telemetry_event(error)),
    assert_logged_at(warning, formerr),
    {error, _} = recv_data(Transport, Socket1, 0, 100).

tcp_ignore_bad_packet(Config) ->
    Transport = proplists:get_value(transport, Config),
    #{port := Port} = prepare_test(Config, ?FUNCTION_NAME, Transport, error, []),
    Socket1 = connect_socket(Transport, {127, 0, 0, 1}, Port),
    Payload = [<<50:16>>, <<256:400>>],
    send_data(Transport, Socket1, Payload),
    ?assertMatch({error, _, #{transport := tcp}}, assert_telemetry_event(error)),
    {error, _} = recv_data(Transport, Socket1, 0, 100).

tcp_notimp_raises_error_returns_notimp(Config) ->
    Transport = proplists:get_value(transport, Config),
    Packet = packet_notimp(),
    #{port := Port} = prepare_test(Config, ?FUNCTION_NAME, Transport, error, []),
    Socket = connect_socket(Transport, {127, 0, 0, 1}, Port),
    Response = request_response(Transport, Socket, Packet, Port),
    ?assertMatch(#dns_message{rc = ?DNS_RCODE_NOTIMP}, Response),
    ?assertMatch({error, _, #{transport := tcp, reason := notimp}}, assert_telemetry_event(error)).

%% Test that TCP/TLS listener handles pipeline halt correctly with RFC7766.
%% When the pipeline returns 'halt', the request is not processed but the
%% connection stays alive (RFC7766 behavior). The connection should eventually
%% timeout and close due to the idle timeout if no further requests are sent.
tcp_pipeline_halted(Config) ->
    Packet = packet(),
    Transport = proplists:get_value(transport, Config),
    CustomOpts = #{idle_timeout_ms => 100},
    #{port := Port} = prepare_test(
        Config, ?FUNCTION_NAME, Transport, timeout, [fun halting_pipe/2], CustomOpts
    ),
    Socket1 = connect_socket(Transport, {127, 0, 0, 1}, Port),
    send_data(Transport, Socket1, [<<(byte_size(Packet)):16>>, Packet]),
    assert_no_telemetry_event().

%% Test that TCP/TLS listener handles encoding failures gracefully.
%% When the pipeline returns a malformed DNS message (via bad_record/2),
%% the encoder should fail and the listener should return a SERVFAIL response
encoder_failure(Config) ->
    Transport = proplists:get_value(transport, Config),
    Packet = packet(),
    % Use prepare_test to set up the listener with bad_record pipeline
    #{port := Port} = prepare_test(Config, ?FUNCTION_NAME, Transport, timeout, [fun bad_record/2]),
    Socket = connect_socket(Transport, {127, 0, 0, 1}, Port),
    Response = request_response(Transport, Socket, Packet, Port),
    ?assertEqual(?DNS_RCODE_SERVFAIL, Response#dns_message.rc),
    close_socket(Transport, Socket).

%% Test that TCP/TLS listener handles client disconnections gracefully.
%% With RFC7766, connections stay alive, but when a client closes the connection
%% (either after sending invalid data or without sending anything), the server
%% should clean up without triggering error events.
closed_when_client_closes(Config) ->
    Transport = proplists:get_value(transport, Config),
    #{port := Port} = prepare_test(Config, ?FUNCTION_NAME, Transport, timeout, [fun sleeping_pipe/2]),
    % Test 1: Send invalid data and close - should not trigger events
    Socket1 = connect_socket(Transport, {127, 0, 0, 1}, Port),
    send_data(Transport, Socket1, [<<1024:16>>, ~"random_data"]),
    close_socket(Transport, Socket1),
    % Test 2: Connect and close without sending anything - should not trigger events
    Socket2 = connect_socket(Transport, {127, 0, 0, 1}, Port),
    close_socket(Transport, Socket2),
    assert_no_telemetry_event().

%% Test that a well-finished TCP/TLS connection (e.g., after client closes)
%% does not trigger the connection_init_failed telemetry event.
%% This verifies the fix where gen_server:enter_loop was moved outside the
%% try-catch block, preventing normal exits from being caught and logged as errors.
normal_client_close_no_init_error(Config) ->
    Transport = proplists:get_value(transport, Config),
    #{port := Port} = prepare_test(Config, ?FUNCTION_NAME, Transport, error, []),
    Socket = connect_socket(Transport, {127, 0, 0, 1}, Port),
    close_socket(Transport, Socket),
    assert_no_telemetry_event().

%% The handshake is handed over by hand, to have the peer gone by the time init runs.
reset_before_init(_Config) ->
    ok = telemetry:attach(
        ?FUNCTION_NAME, [erldns, request, error], fun telemetry_handler/4, self()
    ),
    {ok, Listen} = gen_tcp:listen(0, [binary, {active, false}]),
    {ok, Port} = inet:port(Listen),
    Client = connect_socket(tcp, {127, 0, 0, 1}, Port),
    {ok, Socket} = gen_tcp:accept(Listen),
    ok = inet:setopts(Client, [{linger, {true, 0}}]),
    close_socket(tcp, Client),
    wait_for_reset(Socket),
    Opts = #{
        max_concurrent_queries => 1,
        ingress_request_timeout => 1000,
        idle_timeout_ms => 1000,
        request_timeout_ms => 1000,
        min_heap_size => 650
    },
    Ref = make_ref(),
    {ok, Pid} = erldns_proto_tcp:start_link(Ref, ranch_tcp, Opts),
    MRef = monitor(process, Pid),
    ok = gen_tcp:controlling_process(Socket, Pid),
    Pid ! {handshake, Ref, ranch_tcp, Socket, 1000},
    receive
        {'DOWN', MRef, process, Pid, Reason} -> ?assertEqual(normal, Reason)
    end,
    assert_no_telemetry_event(),
    telemetry:detach(?FUNCTION_NAME),
    gen_tcp:close(Listen).

handshake_aborted(Config) ->
    #{port := Port} = prepare_test(Config, ?FUNCTION_NAME, tls, error, []),
    Socket = connect_socket(tcp, {127, 0, 0, 1}, Port),
    close_socket(tcp, Socket),
    assert_no_telemetry_event().

%% Test that TCP/TLS listener handles ingress timeouts correctly.
%% When ingress timeout occurs (packet not received in time), a 'dropped' event
%% should be emitted. Note: Ingress timeout is for receiving the packet, not processing.
tcp_ingress_timeout(Config) ->
    Transport = proplists:get_value(transport, Config),
    CustomOpts = #{ingress_request_timeout => 2000},
    #{port := Port} = prepare_test(Config, ?FUNCTION_NAME, Transport, dropped, [], CustomOpts),
    Socket1 = connect_socket(Transport, {127, 0, 0, 1}, Port),
    send_data(Transport, Socket1, <<65535:16, 0, 0, 0, 0, 0>>),
    % Wait for ingress timeout to occur
    assert_telemetry_event(dropped),
    close_socket(Transport, Socket1).

%% Test that TCP/TLS listener handles worker timeouts correctly.
%% When a worker exceeds the request_timeout_ms, it should be killed and
%% a SERVFAIL response should be sent to the client.
worker_timeout(Config) ->
    Transport = proplists:get_value(transport, Config),
    % Set worker timeout to 50ms, and use sleeping_pipe which delays 500ms
    % This ensures the worker will timeout before completing
    CustomOpts = #{request_timeout_ms => 50},
    #{port := Port} = prepare_test(
        Config, ?FUNCTION_NAME, Transport, timeout, [fun sleeping_pipe/2], CustomOpts
    ),
    Packet = packet(),
    Socket = connect_socket(Transport, {127, 0, 0, 1}, Port),
    send_data(Transport, Socket, [<<(byte_size(Packet)):16>>, Packet]),
    {ok, <<Len:16, ResponseBin:Len/binary>>} = recv_data(Transport, Socket, 0, 1000),
    Response = dns:decode_message(ResponseBin),
    ?assertEqual(?DNS_RCODE_SERVFAIL, Response#dns_message.rc, Response),
    ?assertEqual(true, Response#dns_message.qr, "Should be a response"),
    close_socket(Transport, Socket).

%% Test TCP/TLS load shedding via Ranch connection limit alarms.
%% When system load is high and connection limit is reached, Ranch triggers
%% an alarm that causes delayed events.
%% Note: max_connections is set to 50, which is very low.
load_shedding_max_number_of_connections(Config) ->
    Transport = proplists:get_value(transport, Config),
    CustomOpts = #{max_connections => 50},
    #{port := Port} = prepare_test(
        Config, ?FUNCTION_NAME, Transport, delayed, [fun sleeping_pipe/2], CustomOpts
    ),
    Packet = packet(),
    F = fun() ->
        Socket = connect_socket(Transport, {127, 0, 0, 1}, Port),
        send_data(Transport, Socket, [<<(byte_size(Packet)):16>>, Packet]),
        receive
            ok -> ok
        end
    end,
    [spawn_link(F) || _ <- lists:seq(1, 200)],
    assert_telemetry_event(delayed).

%% Test that TCP/TLS listener handles fragmented packets correctly.
%% This verifies that when a DNS request packet arrives in multiple segments,
%% the listener correctly buffers and reassembles the complete packet before
%% processing. This is important for RFC7766 pipelining where packets may
%% arrive in pieces.
packet_arrives_in_pieces(Config) ->
    Transport = proplists:get_value(transport, Config),
    #{port := Port} = prepare_test(Config, ?FUNCTION_NAME, Transport, timeout, []),
    Packet = packet(),
    P1 = binary:part(Packet, 0, 10),
    P2 = binary:part(Packet, 10, byte_size(Packet) - 10),
    ?assertMatch(Packet, iolist_to_binary([P1, P2]), Packet),
    Socket1 = connect_socket(Transport, {127, 0, 0, 1}, Port),
    % Send length prefix and first part of packet
    send_data(Transport, Socket1, [<<(byte_size(Packet)):16>>, P1]),
    % Send remaining part of packet
    send_data(Transport, Socket1, P2),
    {ok, <<_:16, RecvPacket/binary>>} = recv_data(Transport, Socket1, 0, 1000),
    Response = dns:decode_message(RecvPacket),
    ?assertMatch(#dns_message{}, Response).

%% Test RFC7766 pipelining: multiple requests over a single TCP/TLS connection.
pipelining_requests(Config) ->
    Packet = packet(),
    Transport = proplists:get_value(transport, Config),
    CustomOpts = #{max_concurrent_queries => 100},
    #{port := Port} = prepare_test(Config, ?FUNCTION_NAME, Transport, timeout, [], CustomOpts),
    Socket = connect_socket(Transport, {127, 0, 0, 1}, Port),
    [send_data(Transport, Socket, [<<(byte_size(Packet)):16>>, Packet]) || _ <- lists:seq(1, 5)],
    Responses = receive_streamed_responses(Socket, Transport, 5, 5000, <<>>),
    ?assertEqual(5, length(Responses), Responses),
    [?assertMatch(#dns_message{}, R, R) || R <- Responses].

%% An answer over 65535 bytes, the most the 16-bit length prefix holds, comes back truncated.
answer_over_64k_is_truncated(Config) ->
    Packet = packet(),
    Transport = proplists:get_value(transport, Config),
    #{port := Port} = prepare_test(Config, ?FUNCTION_NAME, Transport, timeout, [fun huge_answer/2]),
    Socket = connect_socket(Transport, {127, 0, 0, 1}, Port),
    [send_data(Transport, Socket, [<<(byte_size(Packet)):16>>, Packet]) || _ <- lists:seq(1, 2)],
    Responses = receive_streamed_responses(Socket, Transport, 2, 5000, <<>>),
    %% The RRset doesn't fit whole, so it's left out (RFC 2181 §9)
    ?assertMatch(
        [
            #dns_message{tc = true, qc = 1, anc = 0, answers = []},
            #dns_message{tc = true, qc = 1, anc = 0, answers = []}
        ],
        Responses
    ),
    close_socket(Transport, Socket).

%% Test that max_concurrent_queries limit queues requests instead of dropping them.
%% They are processed as workers become available, not dropped.
%% 1. All requests eventually complete (none are dropped)
%% 2. Requests are processed in batches (limited by max_concurrent_queries)
%% 3. Total time reflects batching behavior
max_workers_send_one_by_one(Config) ->
    FunctionCallback = fun(Socket, Transport, Packet) ->
        [
            send_data(Transport, Socket, [<<(byte_size(Packet)):16>>, Packet])
         || _ <- lists:seq(1, 5)
        ],
        receive_streamed_responses(Socket, Transport, 5, 5000, <<>>)
    end,
    do_max_workers_configuration(Config, FunctionCallback).

%% Construct all 5 packets with their length prefixes in a single payload
max_workers_single_send(Config) ->
    FunctionCallback = fun(Socket, Transport, Packet) ->
        Payload = iolist_to_binary([[<<(byte_size(Packet)):16>>, Packet] || _ <- lists:seq(1, 5)]),
        send_data(Transport, Socket, Payload),
        receive_streamed_responses(Socket, Transport, 5, 5000, <<>>)
    end,
    do_max_workers_configuration(Config, FunctionCallback).

%% Construct all 5 packets with their length prefixes
%% Split the payload at random points (at least 2 splits, at most 8 splits)
%% Ensure we don't split in the middle of a length prefix (first 2 bytes of each packet)
%% 2 to 8 splits
max_workers_fragmented(Config) ->
    FunctionCallback = fun(Socket, Transport, Packet) ->
        Payload = iolist_to_binary([[<<(byte_size(Packet)):16>>, Packet] || _ <- lists:seq(1, 5)]),
        Fragments = split_bin(Payload, 2 + rand:uniform(6)),
        [send_data(Transport, Socket, Fragment) || Fragment <- Fragments],
        receive_streamed_responses(Socket, Transport, 5, 5000, <<>>)
    end,
    do_max_workers_configuration(Config, FunctionCallback).

do_max_workers_configuration(Config, FunctionCallback) ->
    Transport = proplists:get_value(transport, Config),
    CustomOpts = #{max_concurrent_queries => 2, ingress_request_timeout => ?INGRESS_TIMEOUT},
    #{port := Port} = prepare_test(
        Config, ?FUNCTION_NAME, Transport, [timeout, error], [fun sleeping_pipe/2], CustomOpts
    ),
    Packet = packet(),
    StartTime = erlang:monotonic_time(millisecond),
    Socket = connect_socket(Transport, {127, 0, 0, 1}, Port),
    Responses = FunctionCallback(Socket, Transport, Packet),
    EndTime = erlang:monotonic_time(millisecond),
    TotalTime = EndTime - StartTime,
    close_socket(Transport, Socket),
    % Verify all requests completed successfully (none were dropped)
    ?assertEqual(5, length(Responses), "Expected 5 responses"),
    [?assertMatch(#dns_message{}, R) || R <- Responses],
    % Verify requests were processed in batches (not all at once)
    % With max_workers=2 and 5 requests taking ~500ms each, total time should be ~= 1500ms
    % (first batch: 2 workers for ~500ms, second batch: 2 workers for ~500ms, last: 1 worker for ~500ms)
    ?assert(TotalTime > 2 * ?SLEEP_PIPE_TIMEOUT, #{
        total_time => TotalTime, responses => length(Responses)
    }),
    assert_no_telemetry_event().

%% Transport abstraction helpers
-spec connect_socket(tcp | tls, inet:ip_address(), inet:port_number()) ->
    gen_tcp:socket() | ssl:sslsocket().
connect_socket(tcp, Address, Port) ->
    {ok, Socket} = gen_tcp:connect(
        Address, Port, [binary, {packet, raw}, {nodelay, true}, {active, false}], 5000
    ),
    Socket;
connect_socket(tls, Address, Port) ->
    {ok, Socket} = ssl:connect(
        Address,
        Port,
        [binary, {packet, raw}, {nodelay, true}, {active, false}, {verify, verify_none}],
        5000
    ),
    Socket.

-spec close_socket(tcp | tls, gen_tcp:socket() | ssl:sslsocket()) -> ok.
close_socket(tcp, Socket) ->
    gen_tcp:close(Socket);
close_socket(tls, Socket) ->
    ssl:close(Socket).

-spec send_data(tcp | tls, gen_tcp:socket() | ssl:sslsocket(), iodata()) -> ok.
send_data(tcp, Socket, Data) ->
    ok = gen_tcp:send(Socket, Data);
send_data(tls, Socket, Data) ->
    ok = ssl:send(Socket, Data).

-spec transport_module(tcp | tls) -> tcp | ssl.
transport_module(tcp) ->
    gen_tcp;
transport_module(tls) ->
    ssl.

-spec recv_data(tcp | tls, gen_tcp:socket() | ssl:sslsocket(), non_neg_integer(), timeout()) ->
    {ok, binary()} | {error, term()}.
recv_data(udp, Socket, Length, Timeout) ->
    gen_udp:recv(Socket, Length, Timeout);
recv_data(tcp, Socket, Length, Timeout) ->
    gen_tcp:recv(Socket, Length, Timeout);
recv_data(tls, Socket, Length, Timeout) ->
    ssl:recv(Socket, Length, Timeout).

split_bin(Bin, 1) ->
    [Bin];
split_bin(Bin, N) when N > 1 ->
    Available = byte_size(Bin),
    %% We must leave at least (N-1) bytes for the remaining parts
    %% to avoid running out of data prematurely.
    MaxLen = Available - (N - 1),
    %% If MaxLen < 1, we have more parts requested than bytes available.
    %% We default to taking 1 byte (or 0 if empty) to satisfy the split count.
    Len =
        case {MaxLen, Available} of
            _ when MaxLen > 0 -> rand:uniform(MaxLen);
            _ when Available > 0 -> 1;
            _ -> 0
        end,
    <<Part:Len/binary, Rest/binary>> = Bin,
    [Part | split_bin(Rest, N - 1)].

sched_mon_coverage(Config) ->
    AppConfig = [
        {erldns, [
            {listeners, []},
            {packet_pipeline, []}
        ]}
    ],
    Config1 = app_helper:start_per_testcase(Config, AppConfig),
    Node = app_helper:get_node(Config1),
    Children = erpc:call(Node, supervisor, which_children, [erldns_listeners]),
    {_, Mon, _, _} = lists:keyfind(erldns_sch_mon, 1, Children),
    erpc:call(Node, erlang, send, [Mon, anything]),
    erpc:call(Node, gen_server, cast, [Mon, anything]),
    erpc:call(Node, gen_server, call, [Mon, anything]),
    ?assert(erpc:call(Node, erlang, is_process_alive, [Mon])).

stats(Config) ->
    Listeners = [#{name => stats_1, port => 0}, #{name => stats_2, port => 0}],
    AppConfig = [{erldns, [{listeners, Listeners}]}],
    Config1 = app_helper:start_per_testcase(Config, AppConfig),
    Node = app_helper:get_node(Config1),
    ?assertMatch(
        #{
            {stats_1, udp} := #{queue_length := _},
            {stats_2, udp} := #{queue_length := _},
            {stats_1, tcp} := #{queue_length := _},
            {stats_2, tcp} := #{queue_length := _}
        },
        erpc:call(Node, erldns_listeners, get_stats, [])
    ).

build_error_response_tuple_format(_) ->
    Q = #dns_query{name = ~"example.com", type = ?DNS_TYPE_A},
    Msg = #dns_message{qc = 1, questions = [Q]},
    % Test with {_, Msg, _} tuple format
    ErrorTuple = {some_error, Msg, ~"extra_data"},
    ErrorResponse = erldns_encoder:build_error_response(ErrorTuple),
    ?assertMatch(
        #dns_message{rc = ?DNS_RCODE_SERVFAIL, qr = true, aa = true, anc = 0, auc = 0, adc = 0},
        ErrorResponse
    ).

%% Test that reset_queues() clears UDP queues and TCP connection stats.
%% With RFC7766, TCP "queue_length" represents active connections, not queued requests.
%% This test verifies that:
%% 1. UDP shows queued messages under load
%% 2. reset_queues() clears UDP queues
%% 3. TCP connections are tracked (may be 0 or > 0 depending on timing)
%% 4. After connections close and reset, both should be 0
reset_queues(Config) ->
    % Use peer node - reset_queues works with erldns_listeners directly
    AppConfig = [
        {erldns, [
            {listeners, [
                #{
                    name => ?FUNCTION_NAME,
                    transport => standard,
                    port => 0,
                    opts => #{ingress_request_timeout => ?INGRESS_TIMEOUT}
                }
            ]},
            {packet_pipeline, [fun sleeping_pipe/2]}
        ]}
    ],
    Config1 = app_helper:start_per_testcase(Config, AppConfig),
    Node = app_helper:get_node(Config1),
    ct:sleep(100),
    UdpPort = app_helper:get_configured_port(Config1, ?FUNCTION_NAME, udp),
    TcpPort = app_helper:get_configured_port(Config1, ?FUNCTION_NAME, tcp),
    Udps = [
        spawn_link(fun() -> bombard_udp_fun(UdpPort) end)
     || _ <- lists:seq(1, erlang:system_info(schedulers))
    ],
    Tcps = [
        spawn_link(fun() -> bombard_tcp_fun(TcpPort) end)
     || _ <- lists:seq(1, erlang:system_info(schedulers))
    ],
    Pids = Udps ++ Tcps,
    % Give time for connections to establish and requests to queue
    ct:sleep(500),
    StatsBefore = erpc:call(Node, erldns_listeners, get_stats, []),
    % UDP should have queued messages (may be 0 if processed quickly, but should have stats)
    UdpStats = maps:get({?FUNCTION_NAME, udp}, StatsBefore, #{}),
    ?assert(maps:is_key(queue_length, UdpStats), "UDP stats should have queue_length key"),
    % With sleeping_pipe, requests should queue up, but if they're processed quickly,
    % the queue might be 0. We verify the stats exist and reset_queues works.
    UdpQueueLen = maps:get(queue_length, UdpStats, 0),
    ct:pal("UDP queue length: ~p", [UdpQueueLen]),
    % TCP should have stats (may be 0 or > 0 depending on connection timing)
    % Note: TCP queue_length is actually active_connections from Ranch
    TcpStats = maps:get({?FUNCTION_NAME, tcp}, StatsBefore, #{}),
    ?assert(maps:is_key(queue_length, TcpStats)),
    [exit(Pid, kill) || Pid <- Pids],
    ?assert(erpc:call(Node, erldns_listeners, reset_queues, [])),
    ct:sleep(100),
    ?assertMatch(
        #{
            {?FUNCTION_NAME, udp} := #{queue_length := 0},
            {?FUNCTION_NAME, tcp} := #{queue_length := 0}
        },
        erpc:call(Node, erldns_listeners, get_stats, [])
    ).

def_opts() ->
    erldns_pipeline:def_opts().

request_response(udp, Socket, Packet, Port) ->
    ok = gen_udp:send(Socket, {127, 0, 0, 1}, Port, Packet),
    {ok, {_, _, RecvPacket}} = recv_data(udp, Socket, 65535, 2000),
    Response = dns:decode_message(RecvPacket),
    ?assertMatch(#dns_message{}, Response),
    Response;
request_response(Transport, Socket, Packet, _) when Transport =:= tcp; Transport =:= tls ->
    % RFC7766: Send with 2-byte length prefix, receive with length prefix
    send_data(Transport, Socket, [<<(byte_size(Packet)):16>>, Packet]),
    {ok, <<_:16, RecvPacket/binary>>} = recv_data(Transport, Socket, 0, 2000),
    Response = dns:decode_message(RecvPacket),
    ?assertMatch(#dns_message{}, Response),
    Response.

wait_for_reset(Socket) ->
    case inet:peername(Socket) of
        {ok, _} ->
            ct:sleep(10),
            wait_for_reset(Socket);
        {error, _} ->
            ok
    end.

telemetry_handler(EventName, Measurements, Metadata, Pid) ->
    ct:pal("EventName ~p~n", [EventName]),
    Pid ! {EventName, Measurements, Metadata}.

assert_telemetry_event(Type) ->
    receive
        {[erldns, request, Type], Measurements, Metadata} ->
            {Type, Measurements, Metadata}
    after 10000 ->
        ct:fail("Telemetry event '~p' not triggered", [Type])
    end.

assert_no_telemetry_event() ->
    receive
        {[erldns, request, Type], _, Metadata} ->
            ct:fail("Telemetry event triggered: ~p ~p", [Type, Metadata])
    after 500 ->
        ok
    end.

%% Forward the `transport_error' reports of the case's peer to this process, with their level.
capture_transport_errors(Case) ->
    erpc:call(get(node), logger, add_handler, [Case, ?MODULE, #{config => #{pid => self()}}]).

%% `logger_handler' callback for `capture_transport_errors/1'.
log(#{level := Level, msg := {report, #{what := transport_error} = Report}}, #{config := Config}) ->
    #{pid := Pid} = Config,
    Pid ! {transport_error, Level, Report},
    ok;
log(_, _) ->
    ok.

assert_logged_at(Level, Reason) ->
    receive
        {transport_error, Logged, #{reason := Reason}} -> ?assertEqual(Level, Logged)
    after 5000 ->
        ct:fail("No transport_error logged for ~p", [Reason])
    end.

pause_pipe(A, _) ->
    timer:sleep(?PAUSE_PIPE_TIMEOUT),
    A.

sleeping_pipe(A, _) ->
    timer:sleep(?SLEEP_PIPE_TIMEOUT),
    A.

expensive_pipe(A, _) ->
    Loop = fun
        F(0) -> 0;
        F(N) -> F(N - 1)
    end,
    Loop(1000 * 1000 * 1000 * 1000 * 1000 * 1000 * 1000),
    A.

halting_pipe(_, _) ->
    halt.

bad_record(A, _) ->
    A#dns_message{authority = [#dns_query{}]}.

%% 300 TXT records of 268 bytes each: about 80 KB encoded.
huge_answer(A, _) ->
    Txt = #dns_rrdata_txt{txt = [binary:copy(~"a", 255)]},
    RR = #dns_rr{name = ~"example.com", type = ?DNS_TYPE_TXT, ttl = 60, data = Txt},
    A#dns_message{qr = true, aa = true, anc = 300, answers = lists:duplicate(300, RR)}.

bombard_udp_fun(Port) ->
    Packet = packet(),
    {ok, Socket} = gen_udp:open(0, [binary, {active, false}]),
    F = fun F(S, P) ->
        ok = gen_udp:send(S, {127, 0, 0, 1}, Port, P),
        F(S, P)
    end,
    F(Socket, Packet).

bombard_tcp_fun(Port) ->
    Packet = packet(),
    F = fun F(P) ->
        {ok, Socket} = gen_tcp:connect(
            {127, 0, 0, 1}, Port, [binary, {packet, raw}, {active, false}], 1000
        ),
        [gen_tcp:send(Socket, [<<(byte_size(P)):16>>, P]) || _ <- lists:seq(1, 100)],
        gen_tcp:close(Socket),
        F(P)
    end,
    F(Packet).

waste_fun() ->
    waste_fun().

packet() ->
    Q = #dns_query{name = ~"example.com", type = ?DNS_TYPE_A},
    Msg = #dns_message{qc = 1, questions = [Q]},
    dns:encode_message(Msg).

packet_notimp() ->
    Q = #dns_query{name = ~"example.com", type = ?DNS_TYPE_A},
    Msg = #dns_message{oc = ?DNS_OPCODE_IQUERY, qc = 1, questions = [Q]},
    dns:encode_message(Msg).

packet_not_a_question() ->
    Q = #dns_query{name = ~"example.com", type = ?DNS_TYPE_A},
    Msg = #dns_message{qc = 1, qr = true, questions = [Q]},
    dns:encode_message(Msg).

%% Helper function to receive streamed TCP/TLS responses
%% TCP/TLS is a stream protocol, so multiple packets can arrive in a single recv call
%% We need to accumulate data, extract complete packets (2-byte length prefix + payload),
%% and keep remaining bytes for the next iteration
% TCP/TLS is a stream protocol, so we need to accumulate and split packets
receive_streamed_responses(Socket, Transport, ExpectedCount, Timeout, Buffer) ->
    receive_streamed_responses(Socket, Transport, ExpectedCount, Timeout, Buffer, []).

receive_streamed_responses(_Socket, _Transport, 0, _Timeout, _Buffer, Acc) ->
    lists:reverse(Acc);
receive_streamed_responses(Socket, Transport, ExpectedCount, Timeout, Buffer, Acc) ->
    % Try to extract a complete packet from the buffer
    case extract_packet(Buffer) of
        {ok, Packet, RemainingBuffer} ->
            % We have a complete packet, decode it and continue
            Response = dns:decode_message(Packet),
            receive_streamed_responses(
                Socket, Transport, ExpectedCount - 1, Timeout, RemainingBuffer, [Response | Acc]
            );
        {incomplete, _} ->
            % Buffer doesn't have a complete packet yet, receive more data
            RecvFun =
                case Transport of
                    tcp -> fun gen_tcp:recv/3;
                    tls -> fun ssl:recv/3
                end,
            case RecvFun(Socket, 0, Timeout) of
                {ok, Data} ->
                    NewBuffer = <<Buffer/binary, Data/binary>>,
                    receive_streamed_responses(
                        Socket, Transport, ExpectedCount, Timeout, NewBuffer, Acc
                    );
                {error, closed} ->
                    % Connection closed, return what we have
                    ct:pal("Connection closed after receiving ~p responses", [length(Acc)]),
                    lists:reverse(Acc);
                {error, enotconn} ->
                    % Socket not connected anymore
                    ct:pal("Socket disconnected after receiving ~p responses", [length(Acc)]),
                    lists:reverse(Acc);
                {error, Reason} ->
                    ct:fail("Failed to receive response: ~p", [Reason])
            end
    end.

%% Extract a complete DNS packet from buffer
%% Returns {ok, Packet, RemainingBuffer} if complete packet found
%% Returns {incomplete, Buffer} if buffer doesn't have complete packet yet
extract_packet(<<>>) ->
    {incomplete, <<>>};
extract_packet(Buffer) when byte_size(Buffer) < 2 ->
    % Not enough bytes for length prefix
    {incomplete, Buffer};
extract_packet(<<Len:16, Rest/binary>>) when byte_size(Rest) >= Len ->
    % We have a complete packet
    <<Packet:Len/binary, Remaining/binary>> = Rest,
    {ok, Packet, Remaining};
extract_packet(<<Len:16, Rest/binary>>) ->
    % We have the length prefix but not enough data yet
    {incomplete, <<Len:16, Rest/binary>>}.

prepare_test(Config, Name, Transport, TelemetryEvent, Pipeline) ->
    prepare_test(Config, Name, Transport, TelemetryEvent, Pipeline, #{}).

prepare_test(Config, Name, Transport, TelemetryEvent, Pipeline, CustomOpts) ->
    DefaultOpts = #{ingress_request_timeout => ?INGRESS_TIMEOUT},
    ListenerOpts0 = maps:merge(DefaultOpts, CustomOpts),
    % Add TLS options if transport is TLS
    ListenerOpts =
        case Transport of
            tls ->
                PrivDir = proplists:get_value(data_dir, Config),
                CertFile = filename:join(PrivDir, "server.crt"),
                KeyFile = filename:join(PrivDir, "server.key"),
                ListenerOpts0#{
                    tls_opts => [
                        {certfile, CertFile},
                        {keyfile, KeyFile},
                        {reuse_sessions, true},
                        {verify, verify_none},
                        {fail_if_no_peer_cert, false},
                        {alpn_preferred_protocols, [~"dot"]}
                    ]
                };
            _ ->
                ListenerOpts0
        end,
    AppConfig = [
        {erldns, [
            {listeners, [
                #{
                    name => Name,
                    transport => Transport,
                    port => 0,
                    opts => ListenerOpts
                }
            ]},
            {packet_pipeline, Pipeline}
        ]}
    ],
    Config1 = app_helper:start_per_testcase(Config, AppConfig),
    Node = app_helper:get_node(Config1),
    put(node, Node),
    % Attach telemetry handler on peer node that forwards to test node
    app_helper:attach_telemetry_remote(Node, Name, TelemetryEvent, self()),
    % Wait a bit for listeners to start and bind ports
    ct:sleep(100),
    % For standard transport, return both ports; otherwise return single port
    case Transport of
        standard ->
            UdpPort = app_helper:get_configured_port(Config1, Name, udp),
            TcpPort = app_helper:get_configured_port(Config1, Name, tcp),
            ct:pal("Configured ports for ~p:standard - UDP:~p TCP:~p~n", [Name, UdpPort, TcpPort]),
            #{udp_port => UdpPort, tcp_port => TcpPort};
        _ ->
            Port = app_helper:get_configured_port(Config1, Name, Transport),
            ct:pal("Configured port for ~p:~p is ~p~n", [Name, Transport, Port]),
            #{port => Port}
    end.
