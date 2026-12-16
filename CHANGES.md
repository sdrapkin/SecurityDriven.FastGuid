## 🚀 What's New in FastGuid v1.5.0 (`2026-12-15`)

### ✅ Bug fixes & correctness
- Fixed a potential 32-bit integer overflow in `FastGuid.Fill(Span<Guid>)` on very large spans (>= 2 GiB) by chunking large fills safely.
- Hardened `FastGuid.UUID.ExtractDateTimeV7` and `TryExtractDateTimeV7` to validate RFC 9562 variant bits (`10xx`) and `DateTime.MaxValue` bounds, preventing unhandled `ArgumentOutOfRangeException` throws on 48-bit timestamps in years 10000–10889.
- Enforced RFC 4648 §3.5 canonical trailing zero bits in `FromBase64Url` and `TryFromBase64Url`, rejecting non-canonical aliases and guaranteeing strict 1-to-1 round-trip string identity.
- Eliminated `LayoutKind.Auto` `ValueTuple` memory reinterpretation across database, UUIDv7, and Base64Url helpers via a shared `[StructLayout(LayoutKind.Sequential)]` `GuidStruct`.
- Rejected `DateTimeKind.Local` on UTC timestamp overloads in `FastGuid.Database` and `FastGuid.UUID` to prevent silent local-clock misinterpretation, and aligned `CreateVersion7` out-of-range exception behavior with `System.Guid.CreateVersion7`.

### ✨ New APIs & portability
- Removed the little-endian-only architecture restriction: all APIs (including SQL Server, PostgreSQL, UUIDv7, and Base64Url) are now endian-agnostic with zero overhead on little-endian CPUs.
- Added non-throwing `FastGuid.SqlServer.TryGetTimestamp` and `FastGuid.PostgreSql.TryGetTimestamp` helpers (with `DateTime.MaxValue` validation).
- Added `FastGuid.UUID.ExtractDateTimeOffsetV7` and `FastGuid.UUID.TryExtractDateTimeOffsetV7`.
- Added zero-allocation `Guid.TryWriteBase64Url(Span<char>)` and `string?.TryFromBase64Url(out Guid)` extension overloads, and converted `TryFromBase64Url(this ReadOnlySpan<char>, out Guid)` into an extension method.

### ⚡ Performance improvements
- Restored `BeforeFieldInit` on `FastGuid`, preserved natural 4-byte `Guid` alignment in the thread-local buffer, separated cold refill paths (`NoInlining`), and vectorized `FastGuid.Fill(Span<byte>)` with contiguous slice copies and clears.
- Optimized SQL Server timestamp encoding/decoding and Base64Url conversions with direct `Unsafe.ReadUnaligned` / `Unsafe.WriteUnaligned` operations and JIT-constant endianness checks, matching `NewPostgreSqlGuid()` throughput while remaining big-endian safe.
- Unrolled `GuidExtensions` Base64Url encode/decode into 64-bit register operations (avoiding store-to-load forwarding stalls) and halved the `DecodeLookup` table footprint from 256 bytes to 128 bytes.
- Reduced `FastGuid.StringGen.TextDigits` entropy consumption by up to 4x for short PIN/OTP lengths (`<= 14` digits) and switched string-generation loops to native-sized (`nint`) indexing.

### 🛡️ Security & reliability
- Hardened `FastGuid.Reset()` and refill exception safety: eager `CryptographicOperations.ZeroMemory` wipe on the restoring thread, odd-only atomic epoch stepping (`Interlocked.Add(ref s_epoch, 2)` so `s_epoch` never collides with `0`), and deferred index advancement until after buffer refills succeed.
- Added `CryptographicOperations.ZeroMemory` cleanup of the stack scratch buffer in `FastGuid.StringGen.TextDigits`.

## 🚀 What's New in FastGuid v1.4.3 (`2026-06-02`)

### ✅ Bug fixes & correctness
- Fixed a rounding edge-case in UUIDv7 timestamp extraction that could return
  the previous-millisecond for high-precision inputs (affects
  `ExtractDateTimeV7` / `TryExtractDateTimeV7`).

### ⚡ Performance improvements
- Added `ReadOnlySpan<char>` overload for `Guid.FromBase64Url`.
- Improved bounds-check overhead in `FromBase64Url(string)`.

### 🛡️ Reliability
- Hardened `FastGuid.Reset()` to avoid a rare race during VM fork / Lambda
  SnapStart rehydration that could leave stale thread-local buffers referenced.

## 🚀 What's New in FastGuid v1.4.2 (`2026-05-24`)

### 🧩 Full RFC 9562 UUIDv7 Support
- Added the `FastGuid.UUID` static subclass, providing high-performance,
  compliant Version 7 UUID generation (`CreateVersion7`) overloads for `DateTime`,
  `DateTimeOffset`, and standard parameterless calls.
- Added zero-allocation timestamp extraction utilities (`ExtractDateTimeV7` and `TryExtractDateTimeV7`)
  which pull 1-millisecond UTC timestamps out of UUIDv7 identifiers.
- Since `FastGuid` lib targets `.NET 5.0`, all these new additions are not only
  much faster and more capable than `System.Guid`, but also work on older .NET frameworks without
  native `UUIDv7` support.

### 🏎️ Hot-Loop Optimizations (JIT Bounds-Check Stripping)
- Re-engineered the core string compilation loops in `FastGuid.StringGen`
  and the decoding routines in `GuidExtensions` with extra optimizations.

### 🛡️ Strict Unicode Boundary Isolation
- Hardened the `FromBase64Url` and `TryFromBase64Url` decoders
  against malformed data and high-Unicode validation bypasses.

### ☁️ Serverless & Cloud-Native Resiliency
- Added support for VM-Fork & [AWS Lambda SnapStart](https://docs.aws.amazon.com/lambda/latest/dg/snapstart.html)
  [mitigation](https://docs.aws.amazon.com/lambda/latest/dg/csharp-handler.html#csharp-handler-annotations) engine.
- `FastGuid.Reset()` invalidates stale thread-local arrays across cloned micro-VMs.