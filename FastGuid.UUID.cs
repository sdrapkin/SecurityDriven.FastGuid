using System;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace SecurityDriven
{
	public static partial class FastGuid
	{
		// Copyright (c) 2026 Stan Drapkin
		// LICENSE: https://github.com/sdrapkin/SecurityDriven.FastGuid

		/// <summary>
		/// Provides factory and utility methods for working with Universally Unique Identifiers (UUIDs),
		/// specifically focusing on RFC-9562 compliant Version-7 formats.
		/// </summary>
		public static class UUID
		{
			const ushort Version7Mask = 0xF000;
			const ushort Version7Data = 0x7000;

			const byte Variant10xxMask = 0xC0;
			const byte Variant10xxData = 0x80;

			const int DaysTo1970 = 719_162; // (new DateTime(1970, 1, 1) - default(DateTime)).TotalDays
			const long UnixEpochTicks = DaysTo1970 * TimeSpan.TicksPerDay; // 621,355,968,000,000,000
			const long UnixEpochMilliseconds = UnixEpochTicks / TimeSpan.TicksPerMillisecond; // 62,135,596,800,000

			const int DaysTo10000 = 3_652_059; // DateTime.MaxValue is (DaysTo10000 * TicksPerDay) - 1
			const long MaxDateTimeTicks = (DaysTo10000 * TimeSpan.TicksPerDay) - 1; // 3,155,378,975,999,999,999
			const ulong MaxUnixMilliseconds = (ulong)(MaxDateTimeTicks / TimeSpan.TicksPerMillisecond) - (ulong)UnixEpochMilliseconds; // 253,402,300,799,999 (9999-12-31T23:59:59.999Z)

			/// <summary>Creates a new <see cref="Guid" /> according to RFC 9562, following the Version 7 format.</summary>
			/// <returns>A new <see cref="Guid" /> according to RFC 9562, following the Version 7 format.</returns>
			/// <exception cref="ArgumentOutOfRangeException">The system clock is set prior to <see cref="DateTimeOffset.UnixEpoch" />.</exception>
			/// <remarks>
			///     <para>Faster alternative to System.Guid.CreateVersion7().</para>
			///     <para>This uses <see cref="DateTime.UtcNow" /> directly (avoiding <see cref="DateTimeOffset.UtcNow" /> overhead) to determine the Unix Epoch timestamp source.</para>
			///     <para>This seeds the rand_a and rand_b sub-fields with cryptographically strong random data.</para>
			/// </remarks>
			[MethodImpl(MethodImplOptions.AggressiveInlining)]
			public static Guid CreateVersion7() => CreateVersion7FromTicks(DateTime.UtcNow.Ticks, "timestamp");

			/// <summary>Creates a new <see cref="Guid" /> according to RFC 9562, following the Version 7 format.</summary>
			/// <param name="timestamp">The date time offset used to determine the Unix Epoch timestamp.</param>
			/// <returns>A new <see cref="Guid" /> according to RFC 9562, following the Version 7 format.</returns>
			/// <exception cref="ArgumentOutOfRangeException"><paramref name="timestamp" /> represents an offset prior to <see cref="DateTimeOffset.UnixEpoch" />.</exception>
			/// <remarks>
			///     <para>Faster, drop-in alternative to System.Guid.CreateVersion7(DateTimeOffset).</para>
			///     <para>This seeds the rand_a and rand_b sub-fields with cryptographically strong random data.</para>
			/// </remarks>
			[MethodImpl(MethodImplOptions.AggressiveInlining)]
			public static Guid CreateVersion7(DateTimeOffset timestamp) =>
				CreateVersion7FromTicks(timestamp.UtcTicks, nameof(timestamp));

			/// <summary>Creates a new <see cref="Guid"/> according to RFC 9562, following the Version 7 format.</summary>
			/// <param name="utcTimestamp">The UTC timestamp used to determine the Unix Epoch source (<see cref="DateTimeKind.Local"/> is rejected).</param>
			/// <returns>A new <see cref="Guid"/> according to RFC 9562, following the Version 7 format.</returns>
			/// <exception cref="ArgumentException"><paramref name="utcTimestamp"/> has <see cref="DateTimeKind.Local"/>.</exception>
			/// <exception cref="ArgumentOutOfRangeException"><paramref name="utcTimestamp"/> is prior to <see cref="DateTimeOffset.UnixEpoch"/>.</exception>
			/// <remarks>
			///     <para>Convenience method avoiding <see cref="DateTimeOffset"/> conversion overhead.</para>
			///     <para>This method seeds the rand_a and rand_b sub-fields with cryptographically strong random data.</para>
			/// </remarks>
			[MethodImpl(MethodImplOptions.AggressiveInlining)]
			public static Guid CreateVersion7(DateTime utcTimestamp)
			{
				if (utcTimestamp.Kind == DateTimeKind.Local)
					ThrowLocalDateTimeNotSupported(nameof(utcTimestamp));

				return CreateVersion7FromTicks(utcTimestamp.Ticks, nameof(utcTimestamp));
			}//CreateVersion7(DateTime)

			[MethodImpl(MethodImplOptions.AggressiveInlining)]
			static Guid CreateVersion7FromTicks(long ticks, string paramName)
			{
				// Validate prior to consuming a Guid from FastGuid.NewGuid().
				// Because UnixEpochTicks is an exact multiple of TicksPerMillisecond (10,000),
				// ticks < UnixEpochTicks is equivalent to ToUnixTimeMilliseconds() < 0.
				if (ticks < UnixEpochTicks)
					ThrowNegativeTicks(paramName, ticks);

				// 2^48 ms is ~8,920 years (overflows on August 2, 10889), well beyond DateTime.MaxValue (year 9999).
				// Unsigned division by constant 10,000 compiles to a single mul + shr without sign-fixup instructions.
				ulong unix_ts_ms = (ulong)(ticks - UnixEpochTicks) / TimeSpan.TicksPerMillisecond;

				Guid guidv7 = FastGuid.NewGuid();
				ref GuidStruct guidv7Ref = ref GuidStruct.AsRef(ref guidv7);

				guidv7Ref.a = (uint)(unix_ts_ms >> 16);
				guidv7Ref.b = (ushort)unix_ts_ms;
				guidv7Ref.c = (ushort)((guidv7Ref.c & ~Version7Mask) | Version7Data);
				guidv7Ref.d = (byte)((guidv7Ref.d & ~Variant10xxMask) | Variant10xxData);

				return guidv7;
			}//CreateVersion7FromTicks()

			// Matches System.Guid.CreateVersion7's ArgumentOutOfRangeException.ThrowIfNegative(unix_ts_ms, nameof(timestamp)) contract.
			[DoesNotReturn]
			static void ThrowNegativeTicks(string paramName, long ticks)
			{
				long unix_ts_ms = (ticks / TimeSpan.TicksPerMillisecond) - UnixEpochMilliseconds;
				throw new ArgumentOutOfRangeException(
					paramName: paramName,
					actualValue: unix_ts_ms,
					message: $"{paramName} ('{unix_ts_ms}') must be a non-negative value.");
			}//ThrowNegativeTicks()

			[DoesNotReturn]
			static void ThrowLocalDateTimeNotSupported(string paramName) =>
				throw new ArgumentException("DateTimeKind.Local is not supported; provide a UTC DateTime.", paramName);

			[DoesNotReturn]
			static void ThrowInvalidVersion7Guid(string paramName) =>
				throw new ArgumentException("Guid is not a valid RFC 9562 Version-7 Guid or its timestamp exceeds DateTime.MaxValue.", paramName);

			/// <summary>Extracts the UTC <see cref="DateTime"/> from a Version-7 Guid.</summary>
			/// <param name="guidv7">The Version 7 Guid from which to extract the timestamp.</param>
			/// <returns>UTC <see cref="DateTime"/> timestamp with 1-millisecond precision.</returns>
			/// <exception cref="ArgumentException">Thrown when <paramref name="guidv7"/> is not a valid RFC 9562 Version-7 Guid or its timestamp exceeds <see cref="DateTime.MaxValue"/>.</exception>
			/// <remarks>A zero-allocation, high-performance alternative to parsing raw bytes or string representations manually.</remarks>
			public static DateTime ExtractDateTimeV7(Guid guidv7)
			{
				if (!TryExtractTicksV7(guidv7, out long ticks))
					ThrowInvalidVersion7Guid(nameof(guidv7));

				return new DateTime(ticks, DateTimeKind.Utc);
			}//ExtractDateTimeV7()

			/// <summary>Tries to extract a UTC <see cref="DateTime"/> timestamp from a Version 7 Guid.</summary>
			/// <param name="guidv7">The Version 7 Guid.</param>
			/// <param name="timestamp">The extracted UTC timestamp if the operation succeeds; otherwise, <see langword="default"/>.</param>
			/// <returns><see langword="true"/> if <paramref name="guidv7"/> is a valid RFC 9562 Version-7 Guid with a representable <see cref="DateTime"/>; otherwise, <see langword="false"/>.</returns>
			/// <remarks>A non-throwing, zero-allocation alternative to manual sub-array extraction techniques.</remarks>
			public static bool TryExtractDateTimeV7(Guid guidv7, out DateTime timestamp)
			{
				if (TryExtractTicksV7(guidv7, out long ticks))
				{
					timestamp = new DateTime(ticks, DateTimeKind.Utc);
					return true;
				}//if

				timestamp = default;
				return false;
			}//TryExtractDateTimeV7()

			/// <summary>Extracts the UTC <see cref="DateTimeOffset"/> from a Version-7 Guid.</summary>
			/// <param name="guidv7">The Version 7 Guid from which to extract the timestamp.</param>
			/// <returns>UTC <see cref="DateTimeOffset"/> timestamp (offset zero) with 1-millisecond precision.</returns>
			/// <exception cref="ArgumentException">Thrown when <paramref name="guidv7"/> is not a valid RFC 9562 Version-7 Guid or its timestamp exceeds <see cref="DateTimeOffset.MaxValue"/>.</exception>
			public static DateTimeOffset ExtractDateTimeOffsetV7(Guid guidv7)
			{
				if (!TryExtractTicksV7(guidv7, out long ticks))
					ThrowInvalidVersion7Guid(nameof(guidv7));

				return new DateTimeOffset(ticks, TimeSpan.Zero);
			}//ExtractDateTimeOffsetV7()

			/// <summary>Tries to extract a UTC <see cref="DateTimeOffset"/> timestamp from a Version 7 Guid.</summary>
			/// <param name="guidv7">The Version 7 Guid.</param>
			/// <param name="timestamp">The extracted UTC timestamp (offset zero) if the operation succeeds; otherwise, <see langword="default"/>.</param>
			/// <returns><see langword="true"/> if <paramref name="guidv7"/> is a valid RFC 9562 Version-7 Guid with a representable <see cref="DateTimeOffset"/>; otherwise, <see langword="false"/>.</returns>
			public static bool TryExtractDateTimeOffsetV7(Guid guidv7, out DateTimeOffset timestamp)
			{
				if (TryExtractTicksV7(guidv7, out long ticks))
				{
					timestamp = new DateTimeOffset(ticks, TimeSpan.Zero);
					return true;
				}//if

				timestamp = default;
				return false;
			}//TryExtractDateTimeOffsetV7()

			/// <summary>Tries to extract the UTC ticks from a Version-7 Guid. Does not throw.</summary>
			/// <returns><see langword="true"/> if extraction is successful; otherwise, <see langword="false"/>.</returns>
			[MethodImpl(MethodImplOptions.AggressiveInlining)]
			static bool TryExtractTicksV7(Guid guidv7, out long ticks)
			{
				ref readonly GuidStruct guidRef = ref GuidStruct.AsRef(ref guidv7);

				// Validate both RFC 9562 Version 7 (0111) and Variant (10xx) bitfields in a single branch.
				if ((((guidRef.c & Version7Mask) ^ Version7Data) | ((guidRef.d & Variant10xxMask) ^ Variant10xxData)) != 0)
				{
					ticks = default;
					return false;
				}//if

				// 48-bit unsigned Unix milliseconds range up to year 10889; reject values past DateTime.MaxValue (year 9999).
				ulong unix_ts_ms = ((ulong)guidRef.a << 16) | guidRef.b;
				if (unix_ts_ms > MaxUnixMilliseconds)
				{
					ticks = default;
					return false;
				}//if

				ticks = (long)((unix_ts_ms + (ulong)UnixEpochMilliseconds) * TimeSpan.TicksPerMillisecond);
				return true;
			}//TryExtractTicksV7()

		}//static class UUID
	}//class FastGuid
}//ns