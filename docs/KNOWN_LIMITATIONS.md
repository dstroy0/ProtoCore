# Known limitations

The limits of ProtoCore that the design sets, and the warnings that go with them. Most come from the
design: no heap, a fixed size for each buffer, and a single loop. Where you can configure a limit, the text names the
matching `*_SIZE` / `*_MAX` macro. [ROADMAP.md](ROADMAP.md) has the plan to remove some of these limits.
