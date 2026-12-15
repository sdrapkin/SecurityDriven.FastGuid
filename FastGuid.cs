using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;

namespace SecurityDriven
{
	/// <summary>
	/// Provides high-performance, thread-safe methods for generating cryptographically strong GUIDs,
	/// database-optimized GUIDs (SQL Server and PostgreSQL formats for clustered keys and index performance),
	/// random byte filling, and random string generation using various alphabets (Base16, Base32, Base64, Base64Url).
	/// </summary>
	public static partial class FastGuid
	{
		// Copyright (c) 2026 Stan Drapkin
		// LICENSE: https://github.com/sdrapkin/SecurityDriven.FastGuid

		const int GUIDS_PER_THREAD = 1 << 8; // 256 (keep it power-of-2)
		const int GUID_SIZE_IN_BYTES = 16;
		const int BUFFER_SIZE_IN_BYTES = GUIDS_PER_THREAD * GUID_SIZE_IN_BYTES; // 4096

		// Omit Pack = 1 so the runtime preserves natural 4-byte alignment matching System.Guid.
		[StructLayout(LayoutKind.Explicit, Size = BUFFER_SIZE_IN_BYTES)]
		struct Guids
		{
			[FieldOffset(0)] public Guid _guid0;
			[FieldOffset(0)] public byte _byte0;
		}//Guids

		struct Container
		{
			public Guids _guids; // do not move, should be 1st
			public int _epoch; // thread-local copy of s_epoch; zero-initialized
			public byte _idx; // wraps around on 256 (GUIDS_PER_THREAD)
		}//Container

		[ThreadStatic] static Container ts_container; // ts stands for "ThreadStatic"

		/*
			Global epoch. Written only by Reset() via Interlocked.Add (full memory barrier).
			Initialized to 1 so zero-initialized thread-local containers (_epoch == 0) never match
			prior to their first successful FillContainer() call.
			Read by every thread on every NewGuid() and Fill() call, but:
			 -	In steady state (no Reset in flight) the cache line is in Shared state
				on every core simultaneously -> L1 hit, zero coherency traffic, zero contention.
			 -	After Reset(), one invalidation wave, then back to Shared (negligible cost).
			Declared volatile so the JIT cannot hoist/cache the read in a register across calls.
		*/
		static volatile int s_epoch = 1;

		// -----------------------------------------------------------------
		// Public Reset() — call this in your RegisterAfterRestore hook (AWS SnapStart).
		//
		// Effect: the next NewGuid() or Fill() call on ANY thread — including
		// threads already in the pool with stale snapshot buffers — will
		// detect the epoch mismatch, discard its buffer, and refill from
		// RandomNumberGenerator before returning a single byte of output.
		// -----------------------------------------------------------------
		/// <summary>
		/// Invalidates all thread-local GUID buffers. Must be called after every
		/// AWS Lambda SnapStart restore (via RegisterAfterRestore) to guarantee
		/// that no pre-snapshot buffered randomness is ever returned to callers.
		/// Safe to call at any time; idempotent with respect to correctness.
		/// </summary>
		public static void Reset()
		{
			// Interlocked.Add provides a full memory barrier (StoreLoad fence),
			// ensuring the incremented value is visible to all cores before any
			// subsequent NewGuid() / Fill() calls can execute on restored threads.
			// Always odd (1, 3, 5, ..., int.MaxValue, int.MinValue + 1, ..., -1, 1).
			Interlocked.Add(ref s_epoch, 2);

			// Eagerly wipe and reset the *current* thread's container for defense-in-depth.
			ref Container container = ref ts_container;
			CryptographicOperations.ZeroMemory(MemoryMarshal.CreateSpan(ref container._guids._byte0, BUFFER_SIZE_IN_BYTES));
			container._idx = 0;
			container._epoch = 0;
		}//Reset()

		/// <summary>Initializes a new instance of the <see cref="Guid"/> structure.</summary>
		/// <returns>A new <see cref="Guid"/> struct (cryptographically strong 128-bit random value).</returns>
		/// <remarks>A high-performance, thread-safe, lock-free alternative to <see cref="Guid.NewGuid"/>.</remarks>
		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		public static Guid NewGuid()
		{
			ref Container container = ref ts_container;
			byte idx = container._idx;

			// Two conditions that both require NewGuidSlow (refill):
			//   (a) idx == 0: initial call on this thread, or normal buffer exhaustion (every 256 calls)
			//   (b) epoch mismatch: SnapStart restore detected (happens ~never in steady state)
			//
			// Keeping the 1-in-256 refill out of line lets NewGuid() remain a tiny leaf method on the hot path
			// and ensures _idx is never advanced before FillContainer() succeeds.
			if (idx == 0 || container._epoch != s_epoch)
				return NewGuidSlow(ref container);

			container._idx = (byte)(idx + 1); // natural byte overflow (255 -> 0)
			ref Guid slot = ref Unsafe.Add(ref container._guids._guid0, (nint)idx);
			Guid guid = slot;
			slot = default; // wipe the consumed Guid from the thread-local buffer
			return guid;
		}//NewGuid()

		[MethodImpl(MethodImplOptions.NoInlining)]
		static Guid NewGuidSlow(ref Container container)
		{
			container._idx = 0; // preserve idx == 0 invariant if FillContainer throws
			FillContainer(ref container);

			ref Guid slot0 = ref container._guids._guid0;
			Guid guid = slot0;
			slot0 = default; // wipe the consumed Guid from the thread-local buffer
			container._idx = 1;
			return guid;
		}//NewGuidSlow()

		// 512 bytes = 32 GUIDs. Limits one bulk call from consuming more than 1/8th of
		// the thread-local buffer, preventing cache thrashing for larger sequences.
		const int MAX_BYTES_TO_FILL_VIA_GUIDS = 512;
		const int MAX_GUIDS_TO_FILL_VIA_BUFFER = MAX_BYTES_TO_FILL_VIA_GUIDS / GUID_SIZE_IN_BYTES; // 32

		/// <summary>
		/// Fills a span with cryptographically strong random bytes.
		/// </summary>
		/// <param name="data">The span to fill with cryptographically strong random bytes.</param>
		/// <remarks>If <paramref name="data"/> is larger than 512 bytes, <see cref="RandomNumberGenerator.Fill(Span{byte})"/> is used instead.</remarks>
		public static void Fill(Span<byte> data)
		{
			int dataLength = data.Length;
			if (dataLength == 0) return;
			if (dataLength > MAX_BYTES_TO_FILL_VIA_GUIDS)
			{
				RandomNumberGenerator.Fill(data);
				return;
			}//if

			ref Container container = ref ts_container;
			int idx = container._idx;
			int totalGuids = (dataLength + (GUID_SIZE_IN_BYTES - 1)) >>> 4; // 1..32 Guid slots needed

			// Fast path: buffer is initialized, epoch matches, and request fits without wrapping around 256 slots.
			if (idx != 0 && container._epoch == s_epoch && idx + totalGuids <= GUIDS_PER_THREAD)
			{
				MemoryMarshal.CreateReadOnlySpan(
					ref Unsafe.Add(ref container._guids._byte0, (nint)(uint)(idx << 4)),
					dataLength).CopyTo(data);

				MemoryMarshal.CreateSpan(
					ref Unsafe.Add(ref container._guids._guid0, (nint)(uint)idx),
					totalGuids).Clear(); // wipe all partially or fully consumed Guid slots

				container._idx = (byte)(idx + totalGuids); // naturally wraps 256 -> 0
				return;
			}//if

			FillSlow(ref container, data, totalGuids);
		}//Fill(Span<byte>)

		[MethodImpl(MethodImplOptions.NoInlining)]
		static void FillSlow(ref Container container, Span<byte> data, int totalGuids)
		{
			int idx = container._idx;

			// Case 1: uninitialized/exhausted buffer or epoch mismatch -> refill and satisfy directly from slot 0.
			if (idx == 0 || container._epoch != s_epoch)
			{
				container._idx = 0;
				FillContainer(ref container);

				MemoryMarshal.CreateReadOnlySpan(
					ref container._guids._byte0,
					data.Length).CopyTo(data);

				MemoryMarshal.CreateSpan(
					ref container._guids._guid0,
					totalGuids).Clear();

				container._idx = (byte)totalGuids;
				return;
			}//if

			// Case 2: valid buffer wraps around the 256-Guid boundary (1 <= availGuids < totalGuids <= 32).
			int availGuids = GUIDS_PER_THREAD - idx;
			int availBytes = availGuids << 4; // strictly < data.Length

			MemoryMarshal.CreateReadOnlySpan(
				ref Unsafe.Add(ref container._guids._byte0, (nint)(uint)(idx << 4)),
				availBytes).CopyTo(data);

			// Wipe consumed tail slots and reset _idx to 0 prior to FillContainer for exception safety.
			MemoryMarshal.CreateSpan(
				ref Unsafe.Add(ref container._guids._guid0, (nint)(uint)idx),
				availGuids).Clear();
			container._idx = 0;

			FillContainer(ref container);

			int remBytes = data.Length - availBytes;
			int remGuids = totalGuids - availGuids;

			MemoryMarshal.CreateReadOnlySpan(
				ref container._guids._byte0,
				remBytes).CopyTo(data.Slice(availBytes));

			MemoryMarshal.CreateSpan(
				ref container._guids._guid0,
				remGuids).Clear();

			container._idx = (byte)remGuids;
		}//FillSlow()

		/// <summary>Fills a span with cryptographically strong random Guids.</summary>
		/// <param name="data">The span to fill with cryptographically strong random Guids.</param>
		/// <remarks>If <paramref name="data"/> is larger than 32 Guids, <see cref="RandomNumberGenerator.Fill(Span{byte})"/> is used instead.</remarks>
		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		public static void Fill(Span<Guid> data)
		{
			int length = data.Length;
			if (length == 0) return;
			if (length <= MAX_GUIDS_TO_FILL_VIA_BUFFER)
			{
				Fill(MemoryMarshal.CreateSpan(
					ref Unsafe.As<Guid, byte>(ref MemoryMarshal.GetReference(data)),
					length * GUID_SIZE_IN_BYTES));
				return;
			}//if

			FillLarge(data);
		}//Fill(Span<Guid>)

		[MethodImpl(MethodImplOptions.NoInlining)]
		static void FillLarge(Span<Guid> data)
		{
			// Chunk at 64M Guids (1 GiB) to prevent int32 byte-length overflow on spans >= 2 GiB (134,217,728 Guids).
			const int CHUNK_SIZE_IN_GUIDS = 1 << 26;
			while (data.Length > CHUNK_SIZE_IN_GUIDS)
			{
				RandomNumberGenerator.Fill(MemoryMarshal.CreateSpan(
					ref Unsafe.As<Guid, byte>(ref MemoryMarshal.GetReference(data)),
					CHUNK_SIZE_IN_GUIDS * GUID_SIZE_IN_BYTES));
				data = data.Slice(CHUNK_SIZE_IN_GUIDS);
			}//while

			RandomNumberGenerator.Fill(MemoryMarshal.CreateSpan(
				ref Unsafe.As<Guid, byte>(ref MemoryMarshal.GetReference(data)),
				data.Length * GUID_SIZE_IN_BYTES));
		}//FillLarge()

		static void FillContainer(ref Container container)
		{
			// Capture the epoch before filling. If Reset() occurs while the fill is in
			// progress, this stored epoch will no longer match s_epoch and the next
			// NewGuid() or Fill() call will immediately refill the buffer.
			int epochSnapshot = s_epoch;
			RandomNumberGenerator.Fill(MemoryMarshal.CreateSpan(ref container._guids._byte0, BUFFER_SIZE_IN_BYTES));
			container._epoch = epochSnapshot; // associate the refilled buffer with the epoch observed before the fill
		}//FillContainer()
	}//class FastGuid
}//ns