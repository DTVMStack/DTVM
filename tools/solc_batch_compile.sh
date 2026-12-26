#!/bin/bash
# Copyright (C) 2025 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

# Script to compile all Solidity files in subdirectories to JSON using solc
# Usage: ./solc_batch_compile.sh [directory]
# If no directory is provided, defaults to tests/evm_solidity
#
# For each subdirectory, this script looks for a .sol file with the same name
# as the directory and compiles it to JSON format with ABI and bytecode

# Default base directory containing Solidity contracts
DEFAULT_BASE_DIR="tests/evm_solidity"

# Use provided directory or default
BASE_DIR="${1:-$DEFAULT_BASE_DIR}"

# Convert to absolute path if it's a relative path
if [[ ! "$BASE_DIR" = /* ]]; then
    BASE_DIR="$(pwd)/$BASE_DIR"
fi

# Check if base directory exists
if [ ! -d "$BASE_DIR" ]; then
    echo "Error: Directory $BASE_DIR does not exist"
    exit 1
fi

pip install solc-select
for attempt in 1 2 3; do
    if solc-select install 0.8.30; then
        break
    fi
    if (( attempt == 3 )); then
        exit 1
    fi
    echo "solc download failed; retrying (attempt $((attempt + 1))/3)" >&2
    sleep "$((attempt * 5))"
done
solc-select use 0.8.30

# Check if solc is available
if ! command -v solc &> /dev/null; then
    echo "Error: solc compiler not found. Please install Solidity compiler."
    exit 1
fi

echo "Compiling Solidity contracts in $BASE_DIR..."

# Find all subdirectories in the base directory
for dir in "$BASE_DIR"/*/; do
    if [ -d "$dir" ]; then
        # Get the directory name (without path)
        dirname=$(basename "$dir")

        # Check if the corresponding .sol file exists
        sol_file="$dir$dirname.sol"
        json_file="$dir$dirname.json"

        if [ -f "$sol_file" ]; then
            echo "Compiling $sol_file..."
            # Keep the previous fixture until compilation and JSON parsing succeed.
            tmp_file=$(mktemp "$json_file.XXXXXX")
            if solc --evm-version cancun --combined-json abi,bin,bin-runtime "$sol_file" |
                python3 -m json.tool --indent 2 > "$tmp_file"; then
                mv -- "$tmp_file" "$json_file"
                echo "✓ Successfully compiled $dirname.sol to $dirname.json (cancun EVM)"
            else
                rm -f -- "$tmp_file"
                echo "✗ Failed to compile $dirname.sol" >&2
                exit 1
            fi
        else
            echo "Warning: $sol_file not found, skipping directory $dirname"
        fi
    fi
done

echo "Compilation completed."
