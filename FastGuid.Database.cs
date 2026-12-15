using System;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Numerics;
using System.Runtime.CompilerServices;

namespace SecurityDriven
{
	public static partial class FastGuid
	{
		// Copyright (c) 2026 Stan Drapkin
		// LICENSE: https://github.com/sdrapkin/SecurityDriven.FastGuid

		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		static ulong GetValidatedUtcTicks(DateTime timestampUtc)
		{
			if (timestampUtc.Kind == DateTimeKind.Local)
				ThrowLocalDateTimeNotSupported();

			return (ulong)timestampUtc.Ticks;

			[DoesNotReturn]
			static void ThrowLocalDateTimeNotSupported() =>
				throw new ArgumentException("DateTimeKind.Local is not supported; provide a UTC DateTime.", nameof(timestampUtc));
		}//GetValidatedUtcTicks()

		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		static void WriteSqlServerTimestamp(ref Guid guid, ulong ticks)
		{
			// SQL Server compares uniqueidentifier bytes in the order: [10, 11, 12, 13, 14, 15, 8, 9, ...].
			// Given 64-bit ticks = [B7 B6 B5 B4 B3 B2 B1 B0] (from MSB B7 to LSB B0):
			//   RotateRight(ticks, 16) = [B1 B0 B7 B6 B5 B4 B3 B2].
			// Writing that value in big-endian into bytes 8..15 (_d.._k) places:
			//   bytes 8..9   = [B1, B0] (least-significant 2 bytes of ticks)
			//   bytes 10..15 = [B7, B6, B5, B4, B3, B2] (most-significant 6 bytes of ticks)

			ulong value = BitOperations.RotateRight(ticks, 16);
			if (BitConverter.IsLittleEndian)
				value = BinaryPrimitives.ReverseEndianness(value);

			Unsafe.WriteUnaligned(ref GuidStruct.AsRef(ref guid).d, value);
		}//WriteSqlServerTimestamp()

		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		static void WritePostgreSqlTimestamp(ref Guid guid, ulong ticks)
		{
			// PostgreSQL compares UUIDs in RFC 9562 big-endian wire format via memcmp (bytes 0..15).
			// Assigning big-endian significance to native _a (32-bit), _b (16-bit), _c (16-bit)
			// produces sequential ordering across Npgsql and Guid.TryWriteBytes(..., bigEndian: true)
			// on both little-endian and big-endian CLR platforms.
			ref GuidStruct layout = ref GuidStruct.AsRef(ref guid);
			layout.a = (uint)(ticks >> 32);
			layout.b = (ushort)(ticks >> 16);
			layout.c = (ushort)ticks;
		}//WritePostgreSqlTimestamp()

		/// <summary>
		/// Returns a new Guid optimized for use as a SQL Server clustered key.
		/// Guid structure is [8 random bytes][8 bytes of SQL Server ordered DateTime.UtcNow].
		/// Each Guid should be sequential within 100-nanosecond UtcNow precision limits.
		/// 64-bit cryptographic randomness adds uniqueness for timestamp collisions and provides reasonable unguessability and protection against online brute-force attacks.
		/// </summary>
		/// <returns>Guid for SQL-Server clustered key.</returns>
		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		public static Guid NewSqlServerGuid()
		{
			Guid guid = FastGuid.NewGuid();
			WriteSqlServerTimestamp(ref guid, (ulong)DateTime.UtcNow.Ticks);
			return guid;
		}//NewSqlServerGuid()

		/// <summary>
		/// Returns a new Guid optimized for use as a SQL Server clustered key.
		/// Guid structure is [8 random bytes][8 bytes of SQL Server ordered timestampUtc].
		/// 64-bit cryptographic randomness adds uniqueness for timestamp collisions and provides reasonable unguessability and protection against online brute-force attacks.
		/// </summary>
		/// <param name="timestampUtc">UTC timestamp (<see cref="DateTimeKind.Local"/> is rejected).</param>
		/// <returns>Guid for SQL-Server clustered key.</returns>
		/// <exception cref="ArgumentException">Thrown if <paramref name="timestampUtc"/> has <see cref="DateTimeKind.Local"/>.</exception>
		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		public static Guid NewSqlServerGuid(DateTime timestampUtc)
		{
			ulong ticks = GetValidatedUtcTicks(timestampUtc);
			Guid guid = FastGuid.NewGuid();
			WriteSqlServerTimestamp(ref guid, ticks);
			return guid;
		}//NewSqlServerGuid(DateTime)

		/// <summary>
		/// Returns a new Guid optimized for use as a PostgreSQL index key.
		/// Guid structure is [8 bytes of PostgreSQL-ordered timestampUtc][8 random bytes].
		/// Each Guid should be sequential within 100-nanosecond UtcNow precision limits.
		/// 64-bit cryptographic randomness adds uniqueness for timestamp collisions and provides reasonable unguessability and protection against online brute-force attacks.
		/// Designed for <see href="https://www.npgsql.org">Npgsql</see>, which auto-converts to big-endian wire format, resulting in correct PG::uuid value.
		/// Explicit <see href="https://www.rfc-editor.org/rfc/rfc9562.html#name-uuid-version-7">UUID-v7-like</see> big-endian byte conversion of returned Guid should use
		/// .ToByteArray(bigEndian:true) or .TryWriteBytes(destinationSpan, bigEndian:true).
		/// </summary>
		/// <returns>Guid for PostgreSQL index key.</returns>
		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		public static Guid NewPostgreSqlGuid()
		{
			Guid guid = FastGuid.NewGuid();
			WritePostgreSqlTimestamp(ref guid, (ulong)DateTime.UtcNow.Ticks);
			return guid;
		}//NewPostgreSqlGuid()

		/// <summary>
		/// Returns a new Guid optimized for use as a PostgreSQL index key.
		/// Guid structure is [8 bytes of PostgreSQL-ordered timestampUtc][8 random bytes].
		/// 64-bit cryptographic randomness adds uniqueness for timestamp collisions and provides reasonable unguessability and protection against online brute-force attacks.
		/// Designed for <see href="https://www.npgsql.org">Npgsql</see>, which auto-converts to big-endian wire format, resulting in correct PG::uuid value.
		/// Explicit <see href="https://www.rfc-editor.org/rfc/rfc9562.html#name-uuid-version-7">UUID-v7-like</see> big-endian byte conversion of returned Guid should use
		/// .ToByteArray(bigEndian:true) or .TryWriteBytes(destinationSpan, bigEndian:true).
		/// </summary>
		/// <param name="timestampUtc">UTC timestamp (<see cref="DateTimeKind.Local"/> is rejected).</param>
		/// <returns>Guid for PostgreSQL index key.</returns>
		/// <exception cref="ArgumentException">Thrown if <paramref name="timestampUtc"/> has <see cref="DateTimeKind.Local"/>.</exception>
		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		public static Guid NewPostgreSqlGuid(DateTime timestampUtc)
		{
			ulong ticks = GetValidatedUtcTicks(timestampUtc);
			Guid guid = FastGuid.NewGuid();
			WritePostgreSqlTimestamp(ref guid, ticks);
			return guid;
		}//NewPostgreSqlGuid(DateTime)

		#region SqlServer
		/// <summary>Helper methods for Guids generated by <see cref="NewSqlServerGuid()"/>.</summary>
		public static class SqlServer
		{
			/// <summary>Extracts SqlServer Guid creation timestamp (UTC). Full <see cref="DateTime.UtcNow"/> precision.</summary>
			/// <param name="guid">Guid generated by <see cref="NewSqlServerGuid()"/>.</param>
			/// <returns>SqlServer Guid creation timestamp.</returns>
			/// <exception cref="ArgumentException">Thrown when the encoded timestamp exceeds <see cref="DateTime.MaxValue"/>.</exception>
			public static DateTime GetTimestamp(Guid guid)
			{
				if (!TryGetTimestamp(guid, out DateTime timestamp))
					ThrowInvalidTimestamp();
				return timestamp;

				[DoesNotReturn]
				static void ThrowInvalidTimestamp() =>
					throw new ArgumentException("Guid does not contain a valid DateTime timestamp.", nameof(guid));
			}//GetTimestamp()

			/// <summary>Tries to extract the SqlServer Guid creation timestamp (UTC) without throwing.</summary>
			/// <param name="guid">Guid generated by <see cref="NewSqlServerGuid()"/>.</param>
			/// <param name="timestampUtc">The extracted UTC timestamp if valid; otherwise, <see langword="default"/>.</param>
			/// <returns><see langword="true"/> if the encoded ticks represent a valid <see cref="DateTime"/>; otherwise, <see langword="false"/>.</returns>
			public static bool TryGetTimestamp(Guid guid, out DateTime timestampUtc)
			{
				ulong rotated = Unsafe.ReadUnaligned<ulong>(ref GuidStruct.AsRef(ref guid).d);
				if (BitConverter.IsLittleEndian)
					rotated = BinaryPrimitives.ReverseEndianness(rotated);
				ulong rawTicks = BitOperations.RotateLeft(rotated, 16);

				if (rawTicks > (ulong)DateTime.MaxValue.Ticks)
				{
					timestampUtc = default;
					return false;
				}//if

				timestampUtc = new DateTime((long)rawTicks, DateTimeKind.Utc);
				return true;
			}//TryGetTimestamp()

			/// <summary>Returns the *smallest* Guid for a given timestamp (useful for time-based database range searches).</summary>
			/// <exception cref="ArgumentException">Thrown if <paramref name="timestampUtc"/> has <see cref="DateTimeKind.Local"/>.</exception>
			public static Guid MinGuidForTimestamp(DateTime timestampUtc)
			{
				ulong ticks = GetValidatedUtcTicks(timestampUtc);
				Guid guid = default;
				WriteSqlServerTimestamp(ref guid, ticks);
				return guid;
			}//MinGuidForTimestamp()

			/// <summary>Returns the *largest* Guid for a given timestamp (useful for time-based database range searches).</summary>
			/// <exception cref="ArgumentException">Thrown if <paramref name="timestampUtc"/> has <see cref="DateTimeKind.Local"/>.</exception>
			public static Guid MaxGuidForTimestamp(DateTime timestampUtc)
			{
				ulong ticks = GetValidatedUtcTicks(timestampUtc);
				Guid guid = GuidStruct.CreateAllBitsSet();
				WriteSqlServerTimestamp(ref guid, ticks);
				return guid;
			}//MaxGuidForTimestamp()
		}//static class SqlServer
		#endregion

		#region PostgreSql
		/// <summary>Helper methods for Guids generated by <see cref="NewPostgreSqlGuid()"/>.</summary>
		public static class PostgreSql
		{
			/// <summary>Extracts PostgreSql Guid creation timestamp (UTC). Full <see cref="DateTime.UtcNow"/> precision.</summary>
			/// <param name="guid">Guid generated by <see cref="NewPostgreSqlGuid()"/>.</param>
			/// <returns>PostgreSql Guid creation timestamp.</returns>
			/// <exception cref="ArgumentException">Thrown when the encoded timestamp exceeds <see cref="DateTime.MaxValue"/>.</exception>
			public static DateTime GetTimestamp(Guid guid)
			{
				if (!TryGetTimestamp(guid, out DateTime timestamp))
					ThrowInvalidTimestamp();
				return timestamp;

				[DoesNotReturn]
				static void ThrowInvalidTimestamp() =>
					throw new ArgumentException("Guid does not contain a valid DateTime timestamp.", nameof(guid));
			}//GetTimestamp()

			/// <summary>Tries to extract the PostgreSql Guid creation timestamp (UTC) without throwing.</summary>
			/// <param name="guid">Guid generated by <see cref="NewPostgreSqlGuid()"/>.</param>
			/// <param name="timestampUtc">The extracted UTC timestamp if valid; otherwise, <see langword="default"/>.</param>
			/// <returns><see langword="true"/> if the encoded ticks represent a valid <see cref="DateTime"/>; otherwise, <see langword="false"/>.</returns>
			public static bool TryGetTimestamp(Guid guid, out DateTime timestampUtc)
			{
				ref GuidStruct layout = ref GuidStruct.AsRef(ref guid);
				ulong rawTicks = ((ulong)layout.a << 32) | ((ulong)layout.b << 16) | layout.c;

				if (rawTicks > (ulong)DateTime.MaxValue.Ticks)
				{
					timestampUtc = default;
					return false;
				}//if

				timestampUtc = new DateTime((long)rawTicks, DateTimeKind.Utc);
				return true;
			}//TryGetTimestamp()

			/// <summary>Returns the *smallest* Guid for a given timestamp (useful for time-based database range searches).</summary>
			/// <exception cref="ArgumentException">Thrown if <paramref name="timestampUtc"/> has <see cref="DateTimeKind.Local"/>.</exception>
			public static Guid MinGuidForTimestamp(DateTime timestampUtc)
			{
				ulong ticks = GetValidatedUtcTicks(timestampUtc);
				Guid guid = default;
				WritePostgreSqlTimestamp(ref guid, ticks);
				return guid;
			}//MinGuidForTimestamp()

			/// <summary>Returns the *largest* Guid for a given timestamp (useful for time-based database range searches).</summary>
			/// <exception cref="ArgumentException">Thrown if <paramref name="timestampUtc"/> has <see cref="DateTimeKind.Local"/>.</exception>
			public static Guid MaxGuidForTimestamp(DateTime timestampUtc)
			{
				ulong ticks = GetValidatedUtcTicks(timestampUtc);
				Guid guid = GuidStruct.CreateAllBitsSet();
				WritePostgreSqlTimestamp(ref guid, ticks);
				return guid;
			}//MaxGuidForTimestamp()
		}//static class PostgreSql
		#endregion

	}//class FastGuid
}//ns