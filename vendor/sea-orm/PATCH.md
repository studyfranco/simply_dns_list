SeaORM 2.0.4, from the published Cargo registry release. Three import-only changes gate imports behind the features that use them.
The manifest drops the weak Arrow feature edge from `with-time` because Cargo
otherwise locks the unused Arrow integration and its unmaintained date dependency,
and drops the weak `"chrono?/serde"` edge from `with-json` so enabling JSON support
never pulls `chrono` serde glue into the resolved feature graph.
`simply_dns_list` uses no Arrow or `chrono` APIs. Remove the shared patch when the published
SeaORM release or Cargo resolver can keep Arrow and `chrono` out of each service's resolved
lockfile while retaining `with-time` and all three database drivers. Run the tests and
zero-ignore audit in each checkout that adopts the unpatched release.
