# Change: Native ARM64 SinglePass artifacts

- **Status**: Implemented
- **Date**: 2027-01-01
- **Tier**: Full

## Overview and motivation

Extend [persistent Wasm modules](https://github.com/DTVMStack/DTVM/issues/838)
to native Linux ARM64 and Apple Silicon without serializing process addresses.

## Impact and compatibility

Expose the existing runtime and CLI contracts on these targets. Keep the v1
envelope and x86-64 layout; artifacts remain specific to a compatible build.

## Implementation plan

- [x] Use instance function pointers and symbolic helper slots in ARM64 images.
- [x] Gate installation by target and validate instruction alignment.
- [x] Exercise the same cross-process suite on both native ARM64 runners.

## Risks

Flush the instruction cache after relocation. As on x86-64, the checksum does
not make executable input from an untrusted source safe.
