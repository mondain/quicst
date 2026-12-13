# License and attribution

kuic: `MIT OR Apache-2.0` at `rs/kuic`; identifies quinn-proto as its source and credits quinn authors. kuic-sock uses the same dual licensing.

mvfstr: MIT with copyright Meta Platforms, Inc. and affiliates.

The original code in this project is MIT (see `LICENSE`; MIT is compatible with kuic's MIT OR Apache-2.0 and mvfstr's MIT). When copying an upstream component, preserve that component's original full license notices and copyright metadata in the source distribution. For mvfstr-derived code, include its MIT notice. For kuic/quinn-derived code, retain required upstream notices. Never misattribute imported material to the new project.

This repository currently contains no copied protocol-engine code. kuic, kuic-sock and kongest are used as ordinary crates.io dependencies (not yet added). The source snapshot helper only downloads external repositories into an ignored local `.upstream/` folder.
