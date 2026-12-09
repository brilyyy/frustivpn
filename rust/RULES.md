# Port rules

Behavior the port must keep exactly, learned from corrections. Every agent prompt rust-anything writes includes these rules. Edit them by hand, or add one with `rust-anything rules --add`.

- Pure static C helpers that bridge cannot see are exposed through a test-only shim file reference/src/shim_<unit>.c that #includes the original .c and adds non-static wrappers; never edit the original .c files, and do not add shims to Makefile.am.
- A shim_<unit>.c must #define every exported (non-static) function of the included .c to a shim_orig_<name> before the #include and #undef it after, as shim_userinput.c does; otherwise record links duplicate symbols and breaks recording for every unit.
