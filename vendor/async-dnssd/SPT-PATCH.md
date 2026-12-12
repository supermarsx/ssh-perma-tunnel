# async-dnssd 0.5.1, vendored for SPT

Source: crates.io release 0.5.1 (upstream commit
`42ce6ab34b7aef31f9201549337120b953ebb9ba`). The upstream MIT license remains in
`LICENSE`. This copy includes the full upstream runtime source and examples.

The source change replaces the unmaintained `pin-utils` projections with
`pin-project-lite`. The same members are pinned; the removable `RegisterRecord`
record remains unpinned and the timeout’s sleep remains pinned. A regression test
checks a pinned future-backed stream yields an item and ends on timeout.
SSPI's dependency on this crate is Apple-specific and this package is not
linked into SPT's Windows binaries; it remains part of Cargo's all-target graph.

Remove this patch once a published compatible upstream removes `pin-utils`.
