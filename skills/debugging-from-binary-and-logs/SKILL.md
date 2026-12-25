---
name: debugging-from-binary-and-logs
description: Use when a daemon or firmware service (OpenBMC, embedded Linux, C/C++) misbehaved and the evidence is a compiled binary plus logs, with or without source, a D-Bus capture, or a known-good release. Symptoms include errors that surface far from their cause, callbacks or signals that silently never fire, and regressions between releases.
---

# Debugging from binary and logs

Scripts supply facts; you supply hypotheses. The line that logs the error is where the
fault surfaced, not necessarily where it is.

## Steps

1. **Collect** what exists. On a live BMC: `journalctl -o json` (lg2 entries carry
   `CODE_FILE`, `CODE_LINE`, `CODE_FUNC`) and `busctl monitor` or `busctl capture`.
   Order merged logs by timestamp, never by print order. On a live system also query what
   the log cannot show: `busctl tree`/`introspect`, mapper lookups, file timestamps, hostname.
2. **Extract** (Linux or WSL):
   `python3 scripts/evidence.py --bin BAD --log BAD.log [--good GOOD --good-log GOOD.log] [--trace]`
   `--trace` executes the binaries under gdb; use it only when they are safe to run here.
   Run `--help` for limits. If the script exits with an error, use objdump and gdb directly.

   **Shipped OpenBMC images are stripped 32-bit ARM**, which `evidence.py` rejects. Use
   `python3 scripts/evidence_arm.py PROGRAM [LIB.so...] --journal J.json` instead: it maps
   journal text to file, line and function through lg2's embedded source locations. Pass the
   shared libraries too; a daemon's log line often comes from one. If the journal already has
   `CODE_*` fields, read those; the script is then for text-only logs and for listing log
   calls that never fired. It gives log sites only, not call edges: disassemble around the
   reported address (`gdb-multiarch`) to see what the program does after logging the error.
   Needs `capstone` and `pyelftools`.
3. **Hypothesize**, and for each hypothesis write what the log must contain if it is true.
   Check that. A real defect whose path left no trace in the log is a separate finding.
4. **Test** the leading hypothesis by experiment on a scratch copy: patch a byte, replay the
   inputs, or fake the device with `LD_PRELOAD`. For ARM, boot the image in `qemu-system-arm`.
5. **Check the fix** against delayed delivery, events arriving mid-operation, and recovery.
   For ordering problems, enumerate the interleavings with a small state model.

## Edge labels

| Label | Meaning |
|---|---|
| certain | direct call in the binary; it may still not have run |
| registered | function address passed to another function, with the other constant arguments |
| candidate | possible target of an indirect call |
| observed | seen in a trace of a run |

An empty trace means the tracer needs checking. "Not observed" covers only the traced run.

## Report

Fill in every section, in this order:

1. **Verdict**: one sentence, with status `confirmed by experiment`, `inferred` or `not determined`
2. **Causal chain**: each step with its evidence (log line, address, edge) and label
3. **Ruled out**: each alternative and the evidence against it
4. **Other defects found**: real, but not shown to cause this incident
5. **Unknown**: what is missing, and the capture or test that would settle it
6. **Fix and verification**: what was run, what was not
