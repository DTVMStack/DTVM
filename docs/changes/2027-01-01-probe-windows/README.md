# Rotate control probes within bounded history windows

Status: Implemented

## Motivation

The first lookup of each batch may be consistently cheap or expensive.
A full history trial can also use much of a short batch. Evaluate both
sources of bias independently using fixed control schedules and process
measurements.

## Design

For grouped rings a single byte snapshot chooses a control ordinal.
Retire one high bit at a time, walking positions one through three.
Allow two more positions if fewer than four trial lengths remain.
The first query alone is sampled at eight trial lengths or more.
The plain prefix commits each request in order with the guest's original
load, sentinel, step and latch. Only the selected lookup enters learning.
The deep path ages the hint using the current remaining count.
Array policy is unchanged.

## Rejected alternative

Combining key match and empty exits with a conditional move improved
sparse windows with many successful searches. It slowed down windows
dominated by misses. Keep both original branches on the shallow restart.

The estimator samples a bounded prefix. Periodic inputs can still bias it.
Byte races affect scheduling only. No guest state, timer or additional
mutable storage is involved.

## Verification

Check rotating positions, threshold changes, terminal values and traps.
Use ordered requests with fixed and varying first-query cost, compare
against the previous policy with path swaps, and check both bounds modes.
