# Framework compatibility and prior work

The evaluation baseline is the unmodified Volatility 3 v2.28.2 checkout identified in [EVIDENCE.json](../data/EVIDENCE.json). The package wraps process-layer factories at runtime. The scope of the effect depends on whether a plugin reads through that process layer. It does not replace all data access in Volatility.

[Volatility PR 2043](https://github.com/volatilityfoundation/volatility3/pull/2043) addresses false large-page translations on the development branch. Some baseline disagreements can change with that fix. Repeat each configuration on the exact target revision before generalizing the size of the improvement. The original six-image comparison stays pinned to 2.28.2. See [the separate development-branch check](Develop-Check.md) for three Windows cases on both revisions.

[Frank Block's PTE analysis release](https://insinuator.net/2021/12/release-of-pte-analysis-plugins-for-volatility-3/) discusses image-backed analysis. [His 2023 study](https://dfrws.org/wp-content/uploads/2023/07/block-windowsmemoryforensics.pdf) examines differences in mapped images using memory references. MemTruth focuses on exposing a traceable process read view to existing plugins on two operating systems, with complementary coverage and difference reports. These experiments compare read policies within Volatility.

[Oliveri and Balzarotti](https://arxiv.org/abs/2503.15065) use observations made during collection to measure dump inconsistencies. MemTruth works after collection. Its disagreement labels describe observations within the image.

Earlier draft issue reports remain in the research archive. No upstream submission or endorsement is implied.
