# Architecture

## Purpose

`dnstracer` shows how a DNS name is resolved. It starts at one name server, by default a root server. It follows each delegation to the authoritative servers and prints the path as a tree. It can also print the records that the authoritative servers returned. It is a Rust version of the classic `dnstracer` tool. It is a single command-line binary, with no configuration file, database, or daemon.

## Code map

All the code is in `src/`. Search for the type names.

| Path | Responsibility |
|---|---|
| `src/main.rs` | Sets up tracing, parses and validates `Args`, builds the `RecursiveResolver`, and runs one trace for each first server. |
| `src/args.rs` | `Args` (`clap` derive) and `Args::validate()`, which rejects a source address that conflicts with `-4` or `-6`. |
| `src/resolver.rs` | All DNS work and output: `RecursiveResolver`, the `NameResolver` and `DnsQuerier` traits, their real implementations, the caches, and the printers. |
| `src/opt_name.rs` | `OptName`: a name server (IP address, optional name, optional zone). |

`src/resolver.rs` is the main part of the program:

- `NameResolver` (`TokioNameResolver`) asks the system resolver for NS records and IP addresses.
- `DnsQuerier` (`DefaultDnsQuerier`) sends one query directly to one name server.
- `RecursiveResolver::init` turns `--server` into the first servers.
- `RecursiveResolver::do_recurse` handles one step of the trace and calls itself for the next step.
- `RecursiveResolver::get_next_servers` turns NS records into `OptName` values.
- `RecursiveResolver::show_overview` prints the records for `--overview`.

## Data flow and boundaries

```mermaid
flowchart LR
    CLI[Command line] --> Args[args.rs: Args + validate]
    Args --> Init[init]
    Init -- hostname or '.' --> NR[NameResolver]
    NR --> Sys[(System resolver)]
    Init --> Rec[do_recurse]
    Rec --> Q[DnsQuerier]
    Q -- UDP or TCP --> NS[(Name servers)]
    Rec --> Next[get_next_servers]
    Next -- no glue --> NR
    Next --> Rec
    Rec --> Out[stdout: tree]
    Rec --> Res[results]
    Res --> Ov[show_overview] --> Out2[stdout: overview]
```

The program has two ways to reach DNS:

- **System resolver** (`hickory-resolver`, configured from the host). It only finds addresses of servers: the `--server` hostname, the root NS set for `.`, and NS names without glue.
- **Direct queries** (`hickory-net`) to the servers on the path. UDP by default, TCP with `--tcp`. These queries make the trace.

The output goes to stdout. Errors of one trace go to stderr, and the next first server is still traced.

## One delegation step

```plantuml
@startuml
participant do_recurse as R
participant DnsQuerier as Q
participant "Name server" as S
participant NameResolver as N

R -> R : check depth, caches, query budget
R -> Q : query(server, name, type)
Q -> S : DNS request
S --> Q : response
Q --> R : QueryResult
alt authoritative
  R -> R : print, store the answers
else referral
  R -> R : get_next_servers(NS records, additionals)
  opt no address in the additional section
    R -> N : lookup_ip(ns)
    N --> R : addresses
  end
  R -> R : do_recurse(each next server, depth + 1)
end
@enduml
```

An authoritative answer that has only CNAME records, plus NS records, continues the trace (unless the query type is CNAME).

A failed query is printed in the tree and does not stop the trace. A depth or budget error stops the trace from that first server.

## Invariants and decisions

- **The first query (depth 0) is always for NS records.** The first server can be a recursive server. In that case, the program takes the next servers from the answer section.
- **The trace has two limits.** `MAX_RECURSION_DEPTH` stops infinite recursion. `--max-queries` stops a hostile delegation that fans out without limit. It counts direct queries only, not system resolver lookups, and it is shared by all first servers.
- **Remote data is untrusted.** `escape_controls` escapes the control characters of each record in the overview, because a TXT string can contain terminal escape sequences.
- **State is single-threaded.** The resolver uses `RefCell` and `Cell`, not locks, because nothing is shared across threads. Its async functions are therefore not `Send`.
- **The caches key on (server IP, name).** The positive cache is on by default and the negative cache is off. A cached step prints `(cached)` and sends nothing.
- **The zone is not part of the identity of an `OptName`.** `Eq` and `Hash` ignore it, so the results of one server merge under one key.
- **Next servers are a `BTreeSet`.** This removes duplicates at the source and gives a stable order.
- **The overview sorts records by their text,** because the `Ord` implementation of `Record` gives an unexpected order.
- **DNS and output are injected** (the generic parameters `R`, `Q`, `W`), so the tests run without a network.
- **`tracing` is an optional Cargo feature** (on by default).

## Build and release

On branches, GitLab CI (`.gitlab-ci.yml`) runs format, lint, test, and sort-order jobs. It also cross-builds Linux (musl, GNU) and Windows archives. On a tag, it creates the GitLab release, uploads the archives, and publishes to crates.io with trusted publishing (OIDC, no stored token). The pipeline signs the archives if the signing key is set. The `cargo binstall` metadata in `Cargo.toml` points at these release archives.
