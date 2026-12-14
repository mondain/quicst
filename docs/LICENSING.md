# License and attribution

kuic: `MIT OR Apache-2.0` at `rs/kuic`; identifies quinn-proto as its source and credits quinn authors. kuic-sock uses the same dual licensing.

mvfstr: MIT with copyright Meta Platforms, Inc. and affiliates.

The original code in this project is MIT (see `LICENSE`; MIT is compatible with kuic's MIT OR Apache-2.0 and mvfstr's MIT). When copying an upstream component, preserve that component's original full license notices and copyright metadata in the source distribution. For mvfstr-derived code, include its MIT notice. For kuic/quinn-derived code, retain required upstream notices. Never misattribute imported material to the new project.

Two small pieces are ported, the QPACK Huffman decoder and static table in `crates/quic-wt` (MIT, from web-transport-proto and h3); they are listed in `docs/PROVENANCE.md` with their notices in `NOTICE`, and no protocol-engine code is copied. kuic and kuic-sock are ordinary crates.io dependencies of the test harness and benchmark tool only. The source snapshot helper only downloads external repositories into an ignored local `.upstream/` folder.
