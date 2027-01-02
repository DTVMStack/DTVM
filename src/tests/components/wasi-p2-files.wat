(component
  (import "wasi:filesystem/types@0.2.0" (instance $types
    (export "descriptor" (type $fd (sub resource)))
    (type $descriptor-type-shape (enum
      "unknown" "block-device" "character-device" "directory" "fifo"
      "symbolic-link" "regular-file" "socket"
    ))
    (export "descriptor-type" (type $descriptor-type (eq $descriptor-type-shape)))
    (type $descriptor-flags-shape (flags
      "read" "write" "file-integrity-sync" "data-integrity-sync" "requested-write-sync"
      "mutate-directory"
    ))
    (export "descriptor-flags" (type $descriptor-flags (eq $descriptor-flags-shape)))
    (type $path-flags-shape (flags
      "symlink-follow"
    ))
    (export "path-flags" (type $path-flags (eq $path-flags-shape)))
    (type $open-flags-shape (flags
      "create" "directory" "exclusive" "truncate"
    ))
    (export "open-flags" (type $open-flags (eq $open-flags-shape)))
    (type $error-code-shape (enum
      "access" "would-block" "already" "bad-descriptor" "busy"
      "deadlock" "quota" "exist" "file-too-large" "illegal-byte-sequence"
      "in-progress" "interrupted" "invalid" "io" "is-directory"
      "loop" "too-many-links" "message-size" "name-too-long" "no-device"
      "no-entry" "no-lock" "insufficient-memory" "insufficient-space" "not-directory"
      "not-empty" "not-recoverable" "unsupported" "no-tty" "no-such-device"
      "overflow" "not-permitted" "pipe" "read-only" "invalid-seek"
      "text-file-busy" "cross-device"
    ))
    (export "error-code" (type $error-code (eq $error-code-shape)))
    (export "[method]descriptor.open-at" (func (param "self" (borrow $fd))
      (param "path-flags" $path-flags) (param "path" string)
      (param "open-flags" $open-flags) (param "flags" $descriptor-flags)
      (result (result (own $fd) (error $error-code)))))
    (export "[method]descriptor.get-type" (func (param "self" (borrow $fd))
      (result (result $descriptor-type (error $error-code)))))
    (export "[method]descriptor.read" (func (param "self" (borrow $fd))
      (param "length" u64) (param "offset" u64)
      (result (result (tuple (list u8) bool) (error $error-code)))))))
  (alias export $types "descriptor" (type $descriptor))
  (import "wasi:filesystem/preopens@0.2.0" (instance $preopens
    (export "get-directories" (func (result (list (tuple (own $descriptor) string)))))))

  (core module $mem (memory (export "memory") 1 1))
  (core instance $m (instantiate $mem))
  (alias core export $m "memory" (core memory $memory))
  (core module $heap
    (global $next (mut i32) (i32.const 1024))
    (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
      (global.get $next)
      (global.set $next (i32.and (i32.add (global.get $next) (i32.add (local.get 3) (i32.const 7))) (i32.const -8)))))
  (core instance $a (instantiate $heap))
  (alias core export $a "cabi_realloc" (core func $alloc))
  (alias export $preopens "get-directories" (func $dirs))
  (core func $dirs (canon lower (func $dirs) (memory $memory) (realloc $alloc)))
  (alias export $types "[method]descriptor.open-at" (func $open))
  (core func $open (canon lower (func $open) (memory $memory)))
  (alias export $types "[method]descriptor.get-type" (func $type))
  (core func $type (canon lower (func $type) (memory $memory)))
  (alias export $types "[method]descriptor.read" (func $read))
  (core func $read (canon lower (func $read) (memory $memory) (realloc $alloc)))
  (core func $drop (canon resource.drop $descriptor))

  (core module $guest
    (import "mem" "memory" (memory 1 1))
    (import "host" "dirs" (func $dirs (param i32)))
    (import "host" "open" (func $open (param i32 i32 i32 i32 i32 i32 i32)))
    (import "host" "type" (func $type (param i32 i32)))
    (import "host" "read" (func $read (param i32 i64 i64 i32)))
    (import "host" "drop" (func $drop (param i32)))
    (data (i32.const 128) "note")
    (data (i32.const 144) "missing")
    (data (i32.const 160) "../note")
    (data (i32.const 176) "/note")
    (data (i32.const 192) "a\00b")
    (data (i32.const 208) "..\\note")
    (data (i32.const 224) "\ff")
    (func $check-type (param $id i32) (param $expected i32)
      (call $type (local.get $id) (i32.const 8))
      (if (i32.load8_u (i32.const 8)) (then unreachable))
      (if (i32.ne (i32.load8_u (i32.const 9)) (local.get $expected)) (then unreachable)))
    (func $root (result i32) (local $item i32)
      (call $dirs (i32.const 0))
      (local.set $item (i32.load (i32.const 0)))
      (if (i32.ne (i32.load offset=8 (local.get $item)) (i32.const 1)) (then unreachable))
      (if (i32.ne (i32.load8_u (i32.load offset=4 (local.get $item))) (i32.const 46)) (then unreachable))
      (call $check-type (i32.load (local.get $item)) (i32.const 3))
      (i32.load (local.get $item)))
    ;; 255 = no preopen; 0..36 = error; 256 + byte = data; 512 = EOF.
    (func (export "probe") (param $ptr i32) (param $size i32)
      (param $open-flags i32) (param $flags i32) (param $offset i64)
      (result i32) (local $dir i32) (local $file i32)
      (call $dirs (i32.const 0))
      (if (i32.eqz (i32.load (i32.const 4))) (then (return (i32.const 255))))
      (call $drop (i32.load (i32.load (i32.const 0))))
      (local.set $dir (call $root))
      (call $open (local.get $dir) (i32.const 0) (local.get $ptr) (local.get $size)
        (local.get $open-flags) (local.get $flags) (i32.const 16))
      (call $drop (local.get $dir))
      (if (i32.load8_u (i32.const 16)) (then (return (i32.load8_u (i32.const 20)))))
      (local.set $file (i32.load (i32.const 20)))
      (call $check-type (local.get $file) (i32.const 6))
      (call $read (local.get $file) (i64.const 1) (local.get $offset) (i32.const 24))
      (call $drop (local.get $file))
      (if (i32.load8_u (i32.const 24)) (then (return (i32.load8_u (i32.const 28)))))
      (if (i32.load8_u (i32.const 36))
        (then (if (i32.load (i32.const 32)) (then unreachable)) (return (i32.const 512))))
      (if (i32.ne (i32.load (i32.const 32)) (i32.const 1)) (then unreachable))
      (i32.add (i32.const 256) (i32.load8_u (i32.load (i32.const 28)))))
    (func (export "stale") (result i32) (local $id i32)
      (local.set $id (call $root))
      (call $drop (local.get $id))
      (call $type (local.get $id) (i32.const 0))
      i32.const 0)
    (func (export "read-dir") (result i32) (local $id i32)
      (local.set $id (call $root))
      (call $read (local.get $id) (i64.const 1) (i64.const 0) (i32.const 24))
      (call $drop (local.get $id))
      (if (i32.eqz (i32.load8_u (i32.const 24))) (then unreachable))
      (i32.load8_u (i32.const 28))))
  (core instance $g (instantiate $guest (with "mem" (instance $m))
    (with "host" (instance
      (export "dirs" (func $dirs))
      (export "open" (func $open))
      (export "type" (func $type))
      (export "read" (func $read))
      (export "drop" (func $drop))))))
  (alias core export $g "probe" (core func $probe))
  (func (export "probe") (param "ptr" u32) (param "size" u32)
    (param "open-flags" u32) (param "flags" u32) (param "offset" u64)
    (result u32) (canon lift (core func $probe)))
  (alias core export $g "stale" (core func $stale))
  (func (export "stale") (result u32) (canon lift (core func $stale)))
  (alias core export $g "read-dir" (core func $read-dir))
  (func (export "read-dir") (result u32) (canon lift (core func $read-dir))))
