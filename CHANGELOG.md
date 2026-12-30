# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## main

## v13.5.5

### Fixed

- Over UDP, an EDNS payload size below 512 bytes counts as 512, not 1232.

## v13.5.4

### Changed

- Deleting a zone no longer reads the sync counters of every zone, and the counters take half the memory.

## v13.5.3

### Fixed

- A partial update of a DNSKEY, CDS or CDNSKEY RRSet is signed with the key signing key of every keyset, at the time of the update. DNSKEY was signed with the zone signing key until the zone was reloaded, which made the zone bogus to validators.
- A partial update of the DNSKEY RRSet logs an error when it holds none of the zone's key signing keys, as its signature cannot validate until the zone reloads, and a warning when it holds an algorithm that the zone does not sign with.

## v13.5.2

### Changed

- Zones staged at the same time no longer queue on one lock of the records table.

## v13.5.1

### Fixed

- Records whose names are outside their zone are left out, with a warning.
- A record named above its zone's apex no longer fails the zone's load.

## v13.5.0

### Added

- Listeners take a `min_heap_size` option for the processes that answer queries.
- `erldns_resolver` hands later pipes what the zone holds at the query name, in `query_name_lookup`.

## v13.4.0

### Added

- The admin API accepts port `0`. Use `ranch:get_port(erldns_admin)` to get the port.

## v13.3.0

### Added

- `erldns_questions` emits `[erldns, pipeline, notimp]`, with the opcode, when it answers NOTIMP,
  and `[erldns, pipeline, query_rcode]`, with the RCODE, when a query carries one. It resets that
  RCODE to NOERROR, so every later pipe starts from NOERROR.

### Fixed

- `erldns_resolver` answers from NOERROR whatever RCODE the query carries. NODATA and wildcard
  answers kept the query's RCODE, which RFC 1035 sets only in responses. A query without
  questions gets NOERROR back too.
- `erldns_questions` answers NOTIMP to any opcode but QUERY. `dns:decode_query/1` lets NOTIFY
  through, and the pipeline resolved it as a standard query.
- TCP and TLS answers over 65535 bytes, the most their 16-bit length prefix holds, are truncated
  with TC set instead of going out with a wrapped length.
- `[erldns, request, error]` carries `transport` again for a packet that fails decoding and for a
  UDP worker's exception, as documented. Since v10.5.3 only the log line had it.
- The listeners log a packet `dns:decode_query/1` rejects at warning, not error: the client got it
  wrong, and `[erldns, request, error]` counts it. Exceptions inside a listener stay at error.

## v13.2.0

### Added

- `erldns_edns` keeps the query's CO bit in the response, as it keeps DO.
- `erldns_edns:compact_answers/1` tells whether a message's OPT RR sets CO.

### Changed

- `erldns_dnssec` answers a query that sets DO and CO (RFC 9824 §5.1) for a name a signed zone
  lacks with NXDOMAIN, where it answered NOERROR. The NSEC with NXNAME in its bitmap still proves
  it. Without CO, the answer stays NOERROR.
- Requires dns_erlang 6.1, whose `#dns_optrr{}` carries the CO bit. Answers to queries with and
  without CO are cached apart, as the bit is part of the packet cache key.

## v13.1.0

### Added

- `erldns_zone_pipeline:get_opts/0` returns the zone pipeline's prepared options.
- `erldns_zones:decode_with_opts/2` and `erldns_zones:decode_records_with_opts/2` also return the
  options the zone pipes leave, so that a pipe can hand what it finds back to the caller.
- `[erldns, zone, drop]` telemetry event, once the records of a generation of a zone are dropped.
- `erldns_zone_cache:put_zone_rrsets/5` writes several RRSets of a name with one change of the
  zone's header, moving the sync counter of one of them.

## v13.0.1

### Fixed

- The JSON of a record gives its name with one final dot. A name that the zone gave with its final
  dot had two.

## v13.0.0

This release moves to dns_erlang 6, replaces zone codecs with zone pipes, and answers ANY, EDNS and
DNSSEC queries closer to their RFCs, with breaking changes throughout.

### Upgrading from 12.x

- Replace `dnssec:` with `dns_sec:` in code that calls dns_erlang, and follow its
  [6.0.0 migration guide](https://github.com/dnsimple/dns_erlang/blob/v6.0.0/CHANGELOG.md#migration-guide)
  for DNSSEC keys. The zones that dns_erlang 6 refuses are listed under Changed.
- In a custom packet pipeline, replace `erldns_edns_max_payload_size` with `erldns_edns`, first.
  Every dependency a pipe declares is now checked, so a pipeline that started on 12.x can fail to,
  with an `unsatisfied_dependency` error that names the pipe and what it requires.
- Pipes that read the query's EDNS options find them in the `query_edns_options` pipeline option,
  and add the response's with `erldns_edns:add_option/2`.
- Move the `codecs` of the `zones` configuration to its `pipeline` key, as zone pipes after
  `erldns_zone_standard` (see `erldns_zone_pipeline`), and call `erldns_zones` where you called
  `erldns_zone_codec`.
- Recompile code that matches on `#zone{}`, which has a new `opts` field.
- Answers from signed zones no longer set AD: `{dnssec, #{authenticated_data => true}}` sets it
  again. ANY over UDP is answered minimally: `{minimal_any, #{udp => false}}` answers it in full.

### Added

- A pipe's `deps/0` can list a dependency as `{optional, Module}`: it need not be in the pipeline,
  but must be in its place when it is.
- `erldns_edns_nsid` identifies the server to clients that ask, with NSID (RFC 5001) and the
  `id.server` and `hostname.bind` CH TXT queries (RFC 4892), once `{edns_nsid, #{id => Id}}` is
  set (#390).
- `erldns_zone_cache:put_rrset_sync_counter/4` sets an RRSet's sync counter to any value, even a
  lower one, without touching its records.
- The `pipeline` key of the `zones` configuration lists the pipes the records of a zone go through
  when it is decoded, see `erldns_zone_pipeline`. A pipe's `decode_record/3` gets each record, one
  after the other, both as it was given in JSON, keys erldns doesn't use included, and as the pipes
  before it left it, and can keep in the options what its `decode/2` needs; `decode/2` gets all the
  records at once, after every `decode_record/3`. `erldns_zone_context` and `erldns_zone_standard`
  are the built-in pipes.
- A zone pipe can implement `encode/1` to encode the records of a custom type back to JSON, as
  `erldns_zones:encode/1,2` and the admin API do.
- `erldns_zones:decode/2` decodes a zone as `decode/1` does, with options for the pipes of the zone
  pipeline, and `erldns_zones:decode_records/2` decodes part of a zone, such as an RRSet, with
  `scope` `partial`.
- DNSSEC: zones can be signed with ML-DSA-44 keys, algorithm 18 (draft-westerbaan-dnssec-mldsa-04),
  where `crypto` has it (OTP 28.1+ built against OpenSSL 3.5+).

### Fixed

- The packet cache no longer caches SERVFAIL or other errors, only NOERROR and NXDOMAIN (#393).
- The packet cache now hits answers with additional records, such as glue for NS and MX targets.
- The packet cache ignores the case of names, and a hit answers with the request's question, ID
  and RD bit (#391).
- `erldns_pipeline` now checks every dependency a pipe declares, where it only checked the last
  of each list. A pipeline that used to start can now fail to, for example without
  `erldns_sorter` after `erldns_resolver`, or without `erldns_questions` before `erldns_dnssec`.
- A pipe placed between the two `erldns_packet_cache` appearances no longer passes for coming
  before the cache: a pipe is placed by its first appearance, and its dependents may not appear
  before it at all.
- Responses no longer send back the EDNS options of the query, such as an empty NSID or the
  client's cookie, nor its extended RCODE (#389).
- Responses no longer send back other records the query carries in its additional section, and
  REFUSED answers no longer send back its answer and authority sections.
- A query with an EDNS version above 0 gets BADVERS and nothing else, as RFC 6891 §6.1.3 requires,
  instead of an answer with BADVERS.
- A TCP or TLS client that disconnects right after connecting, or during the TLS handshake, no
  longer causes a `connection_init_failed` error log and `[erldns, request, error]` event.
- ANY at a name matched by a wildcard CNAME is answered with the CNAME, as at a name that owns
  one, instead of following it and answering with every record at its target.
- A zone record that isn't a JSON object no longer fails the decode of its zone when
  `context_options` is set: it is dropped with an `unsupported_record` warning, as it already was
  without them.
- A record whose `context` is `null` is served as one without a context, where it failed the decode
  of its zone when `context_options` was set.
- A DNSSEC keyset that misses a key fails its zone with `{invalid_keyset, MissingKeys}`, instead
  of a `badkey` error whose logged stacktrace held the keyset and its private keys.
- A DNSSEC key of a type erldns doesn't sign with, or that doesn't parse, `keys` that aren't a list,
  and a JSON zone without `name` or `records` fail with `{unsupported_key, Type}`, `invalid_key`,
  `invalid_keysets` and `{invalid_zone, Fields}`, without the private keys in the error or its
  logged stacktrace.
- The additional section only holds the addresses of NS and MX targets at or below the apex of the
  zone that answers. It held those of any target another zone in the cache had records for, so a
  zone's answers carried the records of whichever zone held the names of its nameservers and mail
  exchangers, a zone in other hands included.

### Changed

- `erldns_packet_cache` requires `erldns_questions` earlier in the pipeline.
- Answers from signed zones no longer set AD, as RFC 4035 §3.1.6 requires unless explicitly
  configured; `{dnssec, #{authenticated_data => true}}` sets it again (#394).
- `erldns_edns` replaces `erldns_edns_max_payload_size` and goes first in the pipeline: a pipeline
  with `erldns_questions` before it fails to start.
- `erldns_edns` moves the query's EDNS options to the `query_edns_options` pipeline option, a map
  from option code to option, and pipes add the response's with `erldns_edns:add_option/2`.
  `erldns_resolver` and `erldns_packet_cache` require `erldns_edns`.
- Queries that only differ by their EDNS options, such as each client's cookie, share packet cache
  entries.
- `erldns_edns_ede` requires `erldns_edns`, and no longer adds an OPT RR to the response of a
  query that had none, as RFC 6891 §7 forbids.
- ANY over UDP is answered as RFC 8482 describes, with `HINFO "RFC8482" ""`, signed when the
  query sets DO, and Extended DNS Error 21, instead of every record at the name. A CNAME or HINFO
  RRset at the name still answers. `{minimal_any, #{udp => false}}` turns this off, `tcp => true`
  turns it on over TCP, and `hinfo_ttl` sets the HINFO's TTL, 3600 by default (#395).
- The packet cache keeps answers to ANY apart by transport.
- `erldns_query_throttle` no longer throttles ANY, now answered minimally over UDP, only RRSIG
  queries.
- `context_options` is read when the `erldns_zones` supervisor starts, and no longer on each zone
  decode. An `allow` that isn't a list now fails that start, where it only failed the decode of the
  zones with a record that has a context, and so does a `context_options` that isn't a map, where
  it was ignored.
- The records of zone files go through the zone pipeline, so its pipes see them, and duplicate
  records are dropped.
- `#zone{}` has a new `opts` field, a map of per-zone settings (`erldns:zone_opts()`), empty by
  default, so code matching on it needs recompiling. RRSet changes keep a zone's opts.
- erldns requires dns_erlang 6, which renames `dnssec` to `dns_sec` and keeps the `public_key` of
  a DNSKEY or CDNSKEY as its RDATA's key field, a binary, where the RSA keys of loaded zones were
  `[E, M]`.
- With dns_erlang 6, an SVCB or HTTPS record with `no-default-alpn` and no `alpn` fails its zone
  (RFC 9460 §7.1.1), a DNSKEY or CDNSKEY whose RSA or DSA key the RFCs rule out is dropped, and
  `$INCLUDE` in a zone file reads only files at or under the zone file's directory.
- With dns_erlang 6, a number that starts a zone file line is the record's owner (RFC 1035 §5.1),
  as in reverse zones: `1 IN PTR host.` was a PTR at the owner before it, with a TTL of 1.
- With dns_erlang 6, a keyset whose `valid_until` is before its `inception`, or 2^31 seconds or
  more after it (RFC 4034 §3.1.5), or whose RSA key's size the RFCs rule out, fails to store its
  zone, where it signed RRSIGs that resolvers refuse.

### Updated

- RSA keys sign with the CRT's numbers, as bytes: an A record signs in 129 µs instead of 233 µs
  with a 1024-bit key, and in 257 µs instead of 482 µs with a 1280-bit key, allocating half as
  much (#408).
- dns_erlang 6: UDP replies of up to three records that fit whole encode 1.1–1.3x faster, DNSKEY
  answers with an RSA key encode 1.6x faster with 1.2x less memory, `dns_domain:to_lower/1`, run
  on every query name, is 2.1–3.6x faster, and zone files parse 2.37–8.93x faster with
  4.51–10.16x less memory on large zones.

### Removed

- `erldns_zone_codec`: its `build_zone/4`, `decode/1` and `encode/1,2` move to `erldns_zones`, and
  its `decode_record/1` is replaced by `erldns_zones:decode_records/2`.
- Zone codecs: the `codecs` key of the `zones` configuration, the `erldns_zone_codec` behaviour and
  its `encoder()` and `decoder()` types, and `register_codec/1`, `register_codecs/1` and
  `list_codecs/0`. A pipe in the `pipeline` key, after `erldns_zone_standard`, decodes the records
  of a custom type with its `decode_record/3`, and encodes them back with its `encode/1`. A
  configuration that still sets `codecs`, or that lists a codec in `pipeline`, fails to start.

## v12.0.3

### Fixed

- `erldns:stop_listeners/0` also terminates suspended queries.

### Changed

- `erldns_listeners:reset_queues/0` also empties the async pool queue.

### Updated

- dns_erlang 5.1.2: ECDSA RRSIGs (algorithms 13 and 14) now validate with other resolvers.

## v12.0.2

### Updated

- dns_erlang updated with performance improvements
- Fixed a documentation typo for suspending pipelines

## v12.0.1

### Fixed

- Discarding or committing again a zone that was since replaced no longer deletes its records
  before the grace period has passed, while queries may still be reading them.

### Updated

- Some performance improvements at zone lookups (#379, #380)

## v12.0.0

### Changed

- Replacing a zone is atomic: a query sees the old zone or the new one, never one with records
  missing. The replaced records are deleted after the new `zones.grace_period` (30 seconds by
  default), as are a deleted zone's.
- `#zone{}` has a new `gen` field, so code matching on it needs recompiling. Lookups need a
  header read from the cache: one built by the caller finds no records.
- Replacing a zone keeps its rrset sync counters; only `delete_zone/1` clears them.

### Added

- `stage_zone/1` and `commit_zone/1`, which split `put_zone/1`, with `discard_zone/1`,
  `stage_zone_rrset/4` and `stage_zone_rrset_deletion/3` to handle a staged zone. A staged zone
  is dropped if the process that staged it exits before settling it.

### Fixed

- `put_zone_rrset/4` takes the RRSIGs it keeps from the zone it writes to, not from a child
  zone whose apex is the record's name.

## v11.4.0

### Added

- The pipeline async pool emits `[erldns, pipeline, resume]` when it finishes a suspended
  continuation, pairing the `[erldns, pipeline, suspend]` it emits on accepting one. Both are
  now documented.

## v11.3.2

### Fixed

- The pipeline async pool no longer kills a worker that overruns. The kill also discarded
  whatever that worker had queued in its mailbox, reporting none of it. Overruns are still
  reported as warnings.

## v11.3.1

### Fixed

- The pipeline async pool reports the continuations it sheds. `[erldns, request, dropped]`
  carried no metadata at all, so consumers matching on it never saw a pool drop, and nothing
  was logged either. It now carries `what => async_work_dropped` with the query's transport
  and sojourn time, and logs a notice, as the listeners do.
- The UDP listener's overrun handler passes wpool's report to `[erldns, request, timeout]`
  instead of dropping it.

## v11.3.0

### Fixed

- Referrals carry the delegation's DS RRset and its RRSIG, or an NSEC at the delegation name
  proving there is none (RFC 4035 §3.1.4). The NSEC was synthesized at the QNAME from whatever
  the parent stored below the cut, and the DS was never included.
- The resolver decides a referral before reading the records at a name, at the topmost cut, and
  passes the delegation to the DNSSEC pipe as the `zonecut` opt; the shape of the response and
  the request's own authority section no longer take part. A DS query below a cut is a referral,
  one for the delegation name itself is answered by the parent.
- Delegation NS RRsets, glue, and records occluded by a cut are no longer signed (RFC 4035
  §2.2), and the NSEC at a delegation name is owned by its lowercased form and advertises only
  NS, DS, RRSIG and NSEC (RFC 4034 §4.1.2).
- DS RRsets are signed with the zone signing key on every path.
- Errors from the resolver are no longer completed into a signed NOERROR denial with AD set.

## v11.2.4

### Fixed

- Negative answers carry the SOA in the authority section, and the RRSIG covering it, at the
  minimum of the SOA TTL and the SOA MINIMUM field, as RFC 2308 §3 requires.

## v11.2.3

### Changed

- Minimum supported Erlang/OTP is now 28, as required by `worker_pool` 7.

## v11.2.2

### Updated

- Upgrade dependencies

## v11.2.1

### Changed

- A zone half made of custom types decodes ~70x faster, one almost entirely made of them ~200x; zones of standard types are unaffected.

## v11.2.0

### Added

- `erldns:stop_listeners/0` closes the listener sockets on request, the mirror of `erldns:start_listeners/0`.

## v11.1.1

### Fixed

- Compact denial of existence no longer fails for query names at the 255-octet ceiling, implementing the successor ladder of RFC 4471 §3.1.2.
- Pipeline exception logs now report the reason under `reason`, as every other exception log in the library and as the `m:erldns_pipeline` docs already stated, rather than under `error`.

## v11.1.0

### Fixed

- Listeners and the admin endpoint now adjust their socket options and socket counts to the host platform, ensuring portability to many BSD variants, Windows, and MacOS. (#358).

## v11.0.2

### Fixed

- The OPT RR is now found anywhere in the additional section (RFC 6891 §6.1.1), not only at its head.
- Upgrade dns_erlang to `v5.0.14`

## v11.0.1

### Fixed

- Added the DNS binary payload to logs when the UDP decode crashes

## v11.0.0

### Added

- DNSSEC NSEC type-mapper extension API on `erldns_dnssec:add_nsec_type_mapper/3` lets a pipeline stage register, from its `prepare/1`, how a custom record type widens the NSEC type bitmap (e.g. ALIAS → A).

### Removed

- Removed the `erldns_handler` module and the `packet_handlers` extension mechanism. Migrate handlers to `erldns_pipeline` and NSEC mappers to `erldns_dnssec:add_nsec_type_mapper/3`.

## v10.6.0

### Added

- `autostart_listeners` application environment (default `true`) and `erldns:start_listeners/0`.

## v10.5.6

### Changed

- Updated dependencies

## v10.5.5

### Fixed

- CNAME chains terminating at a zonecut no longer drop earlier hops from the answer section. `maybe_add_zonecut_records/5` previously filtered CNAMEs by target name, which removed any CNAME whose target stayed inside the parent zone — breaking multi-hop chains where only the last hop crossed the cut. The filter now keys off the CNAME owner name, preserving every parent-zone CNAME in the chain.

## v10.5.4

### Changed

- Improve transport logs

## v10.5.3

### Changed

- Improve transport logs
- Improve pipeline dependency error message

## v10.5.2

### Changed

- Export `get_pipeline/0,1` from `erldns_pipeline`

## v10.5.1

### Changed

- Zone loading from zonefiles: records from `dns_zone:parse_file/1` now load successfully.

## v10.5.0

### Added

- Telemetry events to zone creation and deletion [#344](https://github.com/dnsimple/erldns/pull/344)

### Fixed

- Record counters are correctly garbage collected [#344](https://github.com/dnsimple/erldns/pull/344)

## v10.4.4

### Fixed

- Fixes wrong zone reuse and a `case_clause` error when the delegated zone differed from the caller's zone [#341](https://github.com/dnsimple/erldns/pull/341)
- When following delegation chains, `resolve_authoritative/7` keeps track of a recursion depth and stops after 32 steps with a SERVFAIL, preventing infinite loops [#342](https://github.com/dnsimple/erldns/pull/342)
- Simplify restart query operations on CNAME delegations [#343](https://github.com/dnsimple/erldns/pull/343)

## v10.4.3

### Fixed

- Upgrade dns_erlang

## v10.4.2

### Fixed

- `erldns_zone_cache:delete_zone_rrset/5` correctly returns `ok | zone_not_found`

## v10.4.1

### Fixed

- Ensure records are normalised as FQDN when using the sync counter zone cache functionality

## v10.4.0

### Added

- Zone cache: pre-reversed labels (used on every lookup), `zone_name_existence` and one-shot resolved lookups ([#333](https://github.com/dnsimple/erldns/pull/333))
- Helper boolean filters for common record types ([#332](https://github.com/dnsimple/erldns/pull/332))
- Error logging on request timeout ([#332](https://github.com/dnsimple/erldns/pull/332))
- Log ingress and current timestamps when dropping a packet ([#332](https://github.com/dnsimple/erldns/pull/332))
- Richer context on query timeouts (what query actually timed out) ([#332](https://github.com/dnsimple/erldns/pull/332))

### Fixed

- Zone cache and resolver: reworked for performance and correctness; fewer redundant computations at runtime ([#333](https://github.com/dnsimple/erldns/pull/333))
- Optimised `erldns_dnssec` and `erldns_resolver` pipes ([#333](https://github.com/dnsimple/erldns/pull/333))
- Logging and observability: connection idle timeout at debug level; TCP socket errors and ingress timeouts at notice/info; skip logging TCP killed when we killed it ourselves; use `log_metadata` helper; clearer TCP worker log naming ([#332](https://github.com/dnsimple/erldns/pull/332))
- Resolver: tiny list processing improvement; async cancel timers for timers ([#332](https://github.com/dnsimple/erldns/pull/332))
- Upgraded `dns_erlang` dependency with DNSSEC ECDSA fixes

## v10.3.0

### Added

- Allow to use binary strings to specify listener IP
- Allow to use binary strings to specify zones path

## v10.2.1

### Fixed

- Updated changelog

## v10.2.0

### Added

- Pipeline suspension for non-blocking async operations: pipes can return `{suspend, Msg, Opts, AsyncFun}` to run blocking work in a bounded worker pool so listener workers are not blocked ([#327](https://github.com/dnsimple/erldns/pull/327))

## v10.1.1

### Fixed

- Upgraded dns_erlang, which fixes a series of bugs regarding SVCB params ([#329](https://github.com/dnsimple/erldns/pull/329))

## v10.1.0

### Added

- Redesigned RFC compliant codecs for the Admin API ([#325](https://github.com/dnsimple/erldns/pull/325))

### Fixed

- Fixed spurious trailing dots in the admin API ([#325](https://github.com/dnsimple/erldns/pull/325))
- Fixed badly formatted TXT records in the admin API ([#325](https://github.com/dnsimple/erldns/pull/325))

## v10.0.0

### Added

- Better overload management ([#301](https://github.com/dnsimple/erldns/pull/301) [#302](https://github.com/dnsimple/erldns/pull/302) [#306](https://github.com/dnsimple/erldns/pull/306))
- RFC7766 pipelining support for TCP/TLS with concurrent request processing ([#300](https://github.com/dnsimple/erldns/pull/300))
- DNS over TLS (DoT) support per RFC 7858 ([#300](https://github.com/dnsimple/erldns/pull/300))
- Configurable request timeout monitoring for TCP workers with SERVFAIL responses ([#300](https://github.com/dnsimple/erldns/pull/300))
- Codec support for SVCB and HTTPS record types ([#313](https://github.com/dnsimple/erldns/pull/313))
- Codec support for many new record types introduced in `dns_erlang` v4.9.0 ([#312](https://github.com/dnsimple/erldns/pull/312)):
  - OPENPGPKEY (Type 61) — RFC 7929
  - SMIMEA (Type 53) — RFC 8162
  - URI (Type 256) — RFC 7553
  - WALLET (Type 262) — IANA Registration
  - EUI48 (Type 108) and EUI64 (Type 109) — RFC 7043
  - CSYNC (Type 62) — RFC 7477
  - DSYNC (Type 66) — RFC 9859
- Add initial documentation regarding the Admin API ([#316](https://github.com/dnsimple/erldns/pull/316))

### Changed

- Move TCP and UDP ingress timeout configuration to per-listener `opts` map ([#300](https://github.com/dnsimple/erldns/pull/300))
- Rename transport type `both` to `standard` for clarity ([#300](https://github.com/dnsimple/erldns/pull/300))
- Upgrade dns_erlang dependency
  - Includes small performance optimisations
  - Adds support for many new record types
  - Adds `dns:decode_query/1` for early stop of bad input

### Removed

- `rfc_compliant_ent` configuration option. RFC 4592 compliant empty non-terminal (ENT) handling is now always enabled ([#308](https://github.com/dnsimple/erldns/pull/308))
- Global `ingress_tcp_request_timeout` and `ingress_udp_request_timeout` application environment variables are now configured per listener ([#300](https://github.com/dnsimple/erldns/pull/300))

## v9.1.0

### Added

- Implement basic [RFC8914](https://datatracker.ietf.org/doc/rfc8914/) extended errors ([#290](https://github.com/dnsimple/erldns/pull/290))
- Add support for standard DNS zone files (RFC-style) in addition to JSON format, this also improves loading times and initialisation ([#291](https://github.com/dnsimple/erldns/pull/291))
- Admin API now adds extensibility points to include custom HTTP handlers and TLS configuration ([#294](https://github.com/dnsimple/erldns/pull/294))

### Updated

- Update root hints with current values and IPv6 records ([#292](https://github.com/dnsimple/erldns/pull/292))
- Update dependencies ([#299](https://github.com/dnsimple/erldns/pull/299))

## v9.0.0

### Added

- Add support for [RFC6605](https://datatracker.ietf.org/doc/rfc6605/): ECDSA for DNSSEC.
- Add support for [RFC8080](https://datatracker.ietf.org/doc/rfc8080/): Ed22519/Ed448 for DNSSEC.
- Add support for [RFC9077](https://datatracker.ietf.org/doc/rfc9077/): NSEC/NSEC3 TTLs.

### Changed

- Logic for handling DS type queries is changed to be RFC compliant, see: [#285](https://github.com/dnsimple/erldns/pull/285).

### Removed

- Support for encoding/decoding records of type SPF.

### Fixed

- Implement ENTs compliant with [RFC4592](https://datatracker.ietf.org/doc/rfc4592/)

## v8.1.0

### Changed

- Add ENT support for wildcard synthesis meeting RFC 4592 specification requirements ([#279](https://github.com/dnsimple/erldns/pull/279)).
  The behaviour is currently opt-in using the `rfc_compliant_ent` option in _erdns.zones_ config.

## v8.0.0

This release has many optimisations, documentation and code quality improvements.

### Changed

- Rework `erldns_zone_cache` and `erldns_resolver`: algorithm is extensively optimised and now supports ENT correctly.
- Rework `erldns_handler`: behaviour is now improved and clearly defined. Minimum supported handler version is now `2`.
- Split `erldns_resolver` pipe into more granular steps, adding `erldns_resolver_recursive`,
  `erldns_dnssec`, `erldns_sorter`, and `erldns_section_counter`.
- Add `erldns_questions` questions filter to the packet pipeline.
- Update dns_erlang to [v4.3](https://github.com/dnsimple/dns_erlang/releases/tag/v4.3.0) and remove `erldns_records:name_type/1`.
- Accept no SOA record if no RRSIG are required.
- Documentation improvements ([#267](https://github.com/dnsimple/erldns/pull/267))
- Separate edns payload size over UDP as a configurable pipe ([#267](https://github.com/dnsimple/erldns/pull/267))
- Extend pipelines with halt and secondary pipelines ([#268](https://github.com/dnsimple/erldns/pull/268))

### Added

- `[erldns, pipeline, questions]` telemetry event with `#{count => non_neg_integer()}` where `count` is the number of questions removed.
- Document some design decisions ([#265](https://github.com/dnsimple/erldns/pull/265))
- Add TLSA record support ([#270](https://github.com/dnsimple/erldns/pull/270))

### Deprecated

- SPF record support will be removed in the upcoming releases (<https://blog.dnsimple.com/2025/07/discontinuing-spf-record-type/>)

### Fixed

- Stop overwriting SOA RRSIG TTLs ([#264](https://github.com/dnsimple/erldns/pull/264))
- Fix bug with SOA records not updating correctly ([#266](https://github.com/dnsimple/erldns/pull/266))

## v7.0.0

This is a big release full of massive performance improvements and protocol compliance,
but also of breaking changes. Read carefully the changelog and the documentation before migrating.

### Changed

The application is now divided in three core subsystems, that is, _listeners_, _packet pipelines_,
and _zones_, which are configured differently and will require migration.
See `m:erldns_listeners`. `m:erldns_pipeline` and `m:erldns_zones` respectively for documentation
on how to reconfigure.

Telemetry events, as well as logger events, are entirely scoped within these respective subsystems,
that means, that the events are now prefixed with `[erldns, request, _]`, for listener workers,
and `[erldns, pipeline]` for pipeline processing. Similarly, logger events are tagged with
`domain => [erldns, admin | listeners | pipeline | zones]` metadata, and all are structured.

#### Custom parsers and encoders

If you had any custom parser or encoder, you will need to update them to the new API, which unifies
both into a single module. See [`erldns_zone_codec`](https://hexdocs.pm/erldns/12.0.3/erldns_zone_codec.html) for more information on its callbacks. Note
that the `zone_to_erlang/1,2` callbacks are now `decode/1` and `zone_*/x` callbacks are now
`encode/2`, and they all take only maps as input and output respectively.

#### TXT and SPF record formats

TXT and SPF record formats have changed, from a single string, to an array, to support
more complex DNS records & use cases, so that the following:

```json
{
  ...
  "type": "TXT",
  "data": {
    "txt": "\"Hi, this is some text\" \"with extras\""
  }
},
```

becomes

```json
{
  ...
  "type": "TXT",
  "data": {
    "txts": ["Hi, this is some text", "with extras"]
  }
},
```

A warning will be logged for each invalid record, but they will be skipped, and not loaded.

For more important changes, see:

- Refactor the query processing pipeline [#224](https://github.com/dnsimple/erldns/pull/224)
- Reimplement the network stack [#225](https://github.com/dnsimple/erldns/pull/225)
- Rework zones loader [#230](https://github.com/dnsimple/erldns/pull/230)
- Rework zones codecs [#231](https://github.com/dnsimple/erldns/pull/231)
- Rework zones cache [#232](https://github.com/dnsimple/erldns/pull/232)
- Rework documentation and internals [#233](https://github.com/dnsimple/erldns/pull/233)
- Fix overriding packet size in optrr record [#242](https://github.com/dnsimple/erldns/pull/242)
- Upgrade `dns_erlang` to v4.
- Use `segmented_cache` for the zone cache and the throttle modules.

### Added

- Support for OTP28 [#220](https://github.com/dnsimple/erldns/pull/220)
- Support for `dns_erlang` v4, which enforces strings as binaries and options as maps
- Introduce domain tag in logger events [#244](https://github.com/dnsimple/erldns/pull/244)
- zone cache `put_rrset_zone` accepts zone records [#243](https://github.com/dnsimple/erldns/pull/243)
- Add statistic functionality to listeners [#227](https://github.com/dnsimple/erldns/pull/227)

### Removed

- Support for TXT and SPF records with data as a single string, they must be a list of strings instead.
- Support for the `erldns_txt` parser [#248](https://github.com/dnsimple/erldns/pull/248)
- Support for zone parsers taking input as lists [#231](https://github.com/dnsimple/erldns/pull/231)

### Fixed

- Fix DNSSEC timestamps [#234](https://github.com/dnsimple/erldns/pull/234)
- Fix (C)DNS/(C)DNSKEY signing [#235](https://github.com/dnsimple/erldns/pull/235)
- Fix cache non-normalised match bug [#241](https://github.com/dnsimple/erldns/pull/241)

### Security

- Introduce backpressure and load shedding [#240](https://github.com/dnsimple/erldns/pull/240)

## 6.0.2

- Add mailbox length telemetry events.
- Keep the handlers state in an ets table and avoid the singleton gen_server call.

## 6.0.1

- Add terminating context to telemetry span events

## 6.0.0

- Instrument code using telemetry in a metrics agnostic way.

## 5.0.0

- Introduce support for Logger
- Remove lager
- Remove the `erldns_events` singleton.

## 4.3.1

- Export dnssec internal new API endpoint

## 4.3.0

- Add support for NSEC compact denial of existence

## 4.2.4

- Add support for zone records directory loading
- Add the latest `dnstest` version fixing almost all tests

## 4.2.3

- Update `dns_erlang`: fix EDNS0 compliance for truncated records and unsupported versions

## 4.2.2

- Test admin API and fix bugs related to authentication and json encoding

## 4.2.1

- Ensure supervision tree starts correctly

## 4.2.0

- Merge admin and metrics APIs into this repository.

## 4.1.2

- Hide SPF/TXT multipart handling behind a feature flag
- Fix a bug mixing SPF and TXT records

## 4.1.1

- Bugfix handling null in the zone parser json payloads

## 4.1.0

- Introduce SPF/TXT multipart handling (#150)

## 4.0.0

- Add ex_doc support
- Remove support for OpenTelemetry.

## 3.0.0

### Changed

- Bumps to OTP/27
- Replaced "jsx" with "json"
- Bumps to [dns_erlang/v2.0.0](https://hex.pm/packages/dns_erlang/2.0.0)

### Added

- erlfmt
- CONTRIBUTING.md
- CHANGELOG.md
- release process to hex.pm

## 2.2.0

- ...
