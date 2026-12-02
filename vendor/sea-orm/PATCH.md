SeaORM 2.0.4, from the published Cargo registry release. Three import-only changes gate imports behind the features that use them.
The manifest drops the weak Arrow feature edge from `with-time` because Cargo
otherwise locks the unused Arrow integration and its unmaintained date dependency.
`simply_dns_list` uses no Arrow APIs. Remove the shared patch when the published SeaORM release
or Cargo resolver can keep Arrow and `chrono` out of each service's resolved lockfile while
retaining `with-time` and all three database drivers. Run the locked tests and zero-ignore audit
in each checkout that adopts the unpatched release.
