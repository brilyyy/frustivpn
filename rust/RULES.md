# Port rules

Behavior the port must keep exactly, learned from corrections. Every agent prompt rust-anything writes includes these rules. Edit them by hand, or add one with `rust-anything rules --add`.

- Pure static C helpers that bridge cannot see are exposed through a test-only shim file reference/src/shim_<unit>.c that #includes the original .c and adds non-static wrappers; never edit the original .c files, and do not add shims to Makefile.am.
