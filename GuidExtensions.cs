#nullable enable
using System;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace SecurityDriven
{
	/// <summary>Provides extension methods for converting <see cref="Guid"/> instances to and from Base64Url strings.</summary>
	/// <remarks>
	/// These methods allow efficient, zero-intermediary-allocation conversion between <see cref="Guid"/> and its compact
	/// 22-character RFC 4648 Base64Url representation (using canonical <see cref="Guid.ToByteArray()"/> byte ordering).
	/// </remarks>
	public static class GuidExtensions
	{
		// Copyright (c) 2026 Stan Drapkin
		// LICENSE: https://github.com/sdrapkin/SecurityDriven.FastGuid

		const int BASE64URL_LENGTH = 22; // 16 bytes of Guid encoded in unpadded Base64Url is 22 characters long
		const string BASE64URL_LENGTH_STRING = "22"; // for error messages
		const string BASE64URL_ALPHABET_STRING = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

		/// <summary>Converts a <see cref="Guid"/> to a 22-character Base64Url string.</summary>
		/// <param name="guid">The Guid to convert.</param>
		/// <returns>A Base64Url string representation of the Guid (22 chars).</returns>
		public static string ToBase64Url(this Guid guid)
		{
			return string.Create(BASE64URL_LENGTH, guid, static (outCharSpan, g) =>
			{
				EncodeCore(g, ref MemoryMarshal.GetReference(outCharSpan));
			});
		}//ToBase64Url()

		/// <summary>Tries to format a <see cref="Guid"/> as 22 Base64Url characters into <paramref name="destination"/> without allocating.</summary>
		/// <param name="guid">The Guid to format.</param>
		/// <param name="destination">The destination character span (must be at least 22 characters long).</param>
		/// <returns><see langword="true"/> if <paramref name="destination"/> had at least 22 characters; otherwise, <see langword="false"/>.</returns>
		public static bool TryWriteBase64Url(this Guid guid, Span<char> destination)
		{
			if (destination.Length < BASE64URL_LENGTH)
				return false;

			EncodeCore(guid, ref MemoryMarshal.GetReference(destination));
			return true;
		}//TryWriteBase64Url()

		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		static void EncodeCore(Guid guid, ref char outRef)
		{
			GuidStruct.NormalizeLittleEndianFields(ref guid);

			// Load as two 64-bit big-endian words directly via Unsafe.ReadUnaligned (avoiding Span creation,
			// bounds checks, and 1-byte store-to-load forwarding stalls). BitConverter.IsLittleEndian is a JIT constant.
			ref byte guidBytes = ref Unsafe.As<Guid, byte>(ref guid);
			ulong u0 = Unsafe.ReadUnaligned<ulong>(ref guidBytes);
			ulong u1 = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref guidBytes, sizeof(ulong)));
			if (BitConverter.IsLittleEndian)
			{
				u0 = BinaryPrimitives.ReverseEndianness(u0);
				u1 = BinaryPrimitives.ReverseEndianness(u1);
			}//if

			ref char alphaRef = ref MemoryMarshal.GetReference(BASE64URL_ALPHABET_STRING.AsSpan());

			// Bytes 0..5 (top 48 bits of u0) -> chars 0..7
			Unsafe.Add(ref outRef, 0) = Unsafe.Add(ref alphaRef, (nint)(u0 >> 58));
			Unsafe.Add(ref outRef, 1) = Unsafe.Add(ref alphaRef, (nint)((u0 >> 52) & 0x3F));
			Unsafe.Add(ref outRef, 2) = Unsafe.Add(ref alphaRef, (nint)((u0 >> 46) & 0x3F));
			Unsafe.Add(ref outRef, 3) = Unsafe.Add(ref alphaRef, (nint)((u0 >> 40) & 0x3F));
			Unsafe.Add(ref outRef, 4) = Unsafe.Add(ref alphaRef, (nint)((u0 >> 34) & 0x3F));
			Unsafe.Add(ref outRef, 5) = Unsafe.Add(ref alphaRef, (nint)((u0 >> 28) & 0x3F));
			Unsafe.Add(ref outRef, 6) = Unsafe.Add(ref alphaRef, (nint)((u0 >> 22) & 0x3F));
			Unsafe.Add(ref outRef, 7) = Unsafe.Add(ref alphaRef, (nint)((u0 >> 16) & 0x3F));

			// Bytes 6..8 (low 16 bits of u0 + top 8 bits of u1) -> chars 8..11
			uint mid = (uint)((u0 << 8) | (u1 >> 56));
			Unsafe.Add(ref outRef, 8) = Unsafe.Add(ref alphaRef, (nint)((mid >> 18) & 0x3F));
			Unsafe.Add(ref outRef, 9) = Unsafe.Add(ref alphaRef, (nint)((mid >> 12) & 0x3F));
			Unsafe.Add(ref outRef, 10) = Unsafe.Add(ref alphaRef, (nint)((mid >> 6) & 0x3F));
			Unsafe.Add(ref outRef, 11) = Unsafe.Add(ref alphaRef, (nint)(mid & 0x3F));

			// Bytes 9..14 (bits 55..8 of u1) -> chars 12..19
			Unsafe.Add(ref outRef, 12) = Unsafe.Add(ref alphaRef, (nint)((u1 >> 50) & 0x3F));
			Unsafe.Add(ref outRef, 13) = Unsafe.Add(ref alphaRef, (nint)((u1 >> 44) & 0x3F));
			Unsafe.Add(ref outRef, 14) = Unsafe.Add(ref alphaRef, (nint)((u1 >> 38) & 0x3F));
			Unsafe.Add(ref outRef, 15) = Unsafe.Add(ref alphaRef, (nint)((u1 >> 32) & 0x3F));
			Unsafe.Add(ref outRef, 16) = Unsafe.Add(ref alphaRef, (nint)((u1 >> 26) & 0x3F));
			Unsafe.Add(ref outRef, 17) = Unsafe.Add(ref alphaRef, (nint)((u1 >> 20) & 0x3F));
			Unsafe.Add(ref outRef, 18) = Unsafe.Add(ref alphaRef, (nint)((u1 >> 14) & 0x3F));
			Unsafe.Add(ref outRef, 19) = Unsafe.Add(ref alphaRef, (nint)((u1 >> 8) & 0x3F));

			// Byte 15 (low 8 bits of u1) -> chars 20..21 (with 4 canonical zero trailing bits)
			Unsafe.Add(ref outRef, 20) = Unsafe.Add(ref alphaRef, (nint)((u1 >> 2) & 0x3F));
			Unsafe.Add(ref outRef, 21) = Unsafe.Add(ref alphaRef, (nint)((u1 << 4) & 0x30));
		}//EncodeCore()

		/********************************************************
			C# code to generate the 128-byte ASCII DecodeLookup table:
			Span<byte> decodeLookup = stackalloc byte[128];
			decodeLookup.Fill(0xFF); // Initialize with invalid sentinel

			for (var i = 0; i < BASE64URL_ALPHABET_STRING.Length; i++)
			{ decodeLookup[BASE64URL_ALPHABET_STRING[i]] = (byte)i; }

			"[".Dump();
			for (var i = 0; i < decodeLookup.Length; ++i)
				{ Console.Write($"0x{decodeLookup[i]:X2},"); if ((i + 1) % 8 == 0) "".Dump(); }
			"]".Dump();
		*********************************************************/

		// 128-byte RVA static lookup table (2 cache lines) mapping ASCII characters [0x00..0x7F] to Base64Url sextets.
		// Non-ASCII characters (>= 0x80) are rejected by the 0xFF80 mask prior to indexing.
		static ReadOnlySpan<byte> DecodeLookup => new byte[128]
		{
			0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
			0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
			0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
			0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
			0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
			0xFF,0xFF,0xFF,0xFF,0xFF,0x3E,0xFF,0xFF,
			0x34,0x35,0x36,0x37,0x38,0x39,0x3A,0x3B,
			0x3C,0x3D,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
			0xFF,0x00,0x01,0x02,0x03,0x04,0x05,0x06,
			0x07,0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,
			0x0F,0x10,0x11,0x12,0x13,0x14,0x15,0x16,
			0x17,0x18,0x19,0xFF,0xFF,0xFF,0xFF,0x3F,
			0xFF,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F,0x20,
			0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,
			0x29,0x2A,0x2B,0x2C,0x2D,0x2E,0x2F,0x30,
			0x31,0x32,0x33,0xFF,0xFF,0xFF,0xFF,0xFF
		};

		/// <summary>Converts a Base64Url character span back to a <see cref="Guid"/>.</summary>
		/// <param name="base64Url">The Base64Url character span to convert (22 canonical characters).</param>
		/// <returns>The <see cref="Guid"/> represented by <paramref name="base64Url"/>.</returns>
		/// <exception cref="ArgumentException">Thrown when <paramref name="base64Url"/> is not 22 characters long, contains an invalid Base64Url character, or has non-zero trailing slack bits.</exception>
		public static Guid FromBase64Url(this ReadOnlySpan<char> base64Url)
		{
			if (base64Url.Length != BASE64URL_LENGTH)
				Throw_ArgumentException($"{nameof(base64Url)} must be exactly {BASE64URL_LENGTH_STRING} characters long");

			if (!TryFromBase64Url(base64Url, out Guid guid))
				Throw_ArgumentException("Invalid Base64Url character");

			return guid;

			[DoesNotReturn]
			static void Throw_ArgumentException(string message) => throw new ArgumentException(message, nameof(base64Url));
		}//FromBase64Url(ReadOnlySpan<char>)

		/// <summary>Converts a Base64Url string back to a <see cref="Guid"/>.</summary>
		/// <param name="base64Url">The Base64Url string to convert (22 canonical characters).</param>
		/// <returns>The <see cref="Guid"/> represented by <paramref name="base64Url"/>.</returns>
		/// <exception cref="ArgumentNullException">Thrown when <paramref name="base64Url"/> is <see langword="null"/>.</exception>
		/// <exception cref="ArgumentException">Thrown when <paramref name="base64Url"/> is not 22 characters long, contains an invalid Base64Url character, or has non-zero trailing slack bits.</exception>
		public static Guid FromBase64Url(this string base64Url)
		{
			if (base64Url is null)
				Throw_ArgumentNullException();

			return FromBase64Url(base64Url.AsSpan());

			[DoesNotReturn]
			static void Throw_ArgumentNullException() => throw new ArgumentNullException(nameof(base64Url));
		}//FromBase64Url(string)

		/// <summary>Tries to convert a canonical 22-character Base64Url character span to a <see cref="Guid"/>.</summary>
		/// <param name="base64Url">The Base64Url character span to convert.</param>
		/// <param name="guid">When this method returns, contains the decoded <see cref="Guid"/> if successful; otherwise, <see cref="Guid.Empty"/>.</param>
		/// <returns><see langword="true"/> if <paramref name="base64Url"/> was converted successfully; otherwise, <see langword="false"/>. Does not throw.</returns>
		public static bool TryFromBase64Url(this ReadOnlySpan<char> base64Url, out Guid guid)
		{
			if (base64Url.Length != BASE64URL_LENGTH)
			{
				guid = default;
				return false;
			}//if

			ref char inputRef = ref MemoryMarshal.GetReference(base64Url);
			ref byte lookupRef = ref MemoryMarshal.GetReference(DecodeLookup);

			// Decode five 4-char groups (20 chars -> 15 bytes = 120 bits)
			int g0 = Decode4(ref inputRef, ref lookupRef, 0);
			int g1 = Decode4(ref inputRef, ref lookupRef, 4);
			int g2 = Decode4(ref inputRef, ref lookupRef, 8);
			int g3 = Decode4(ref inputRef, ref lookupRef, 12);
			int g4 = Decode4(ref inputRef, ref lookupRef, 16);

			// Decode final 2-char group (chars 20..21 -> byte 15 + 4 canonical zero slack bits)
			uint c20 = Unsafe.Add(ref inputRef, 20);
			uint c21 = Unsafe.Add(ref inputRef, 21);

			if (((g0 | g1 | g2 | g3 | g4) < 0) || (((c20 | c21) & 0xFF80u) != 0))
			{
				guid = default;
				return false;
			}//if

			uint b20 = Unsafe.Add(ref lookupRef, (nint)c20);
			uint b21 = Unsafe.Add(ref lookupRef, (nint)c21);

			// Enforce valid sextets (< 64) AND RFC 4648 Section 3.5 canonical encoding (4 unused low bits of b21 must be 0).
			if (((b20 | b21) >= 64u) || ((b21 & 0x0Fu) != 0))
			{
				guid = default;
				return false;
			}//if

			uint g5 = (b20 << 2) | (b21 >> 4);

			// Pack all 16 decoded bytes into two big-endian 64-bit words and write directly without Span overhead.
			ulong u0 = ((ulong)(uint)g0 << 40) | ((ulong)(uint)g1 << 16) | ((uint)g2 >> 8);
			ulong u1 = ((ulong)(uint)g2 << 56) | ((ulong)(uint)g3 << 32) | ((ulong)(uint)g4 << 8) | g5;

			if (BitConverter.IsLittleEndian)
			{
				u0 = BinaryPrimitives.ReverseEndianness(u0);
				u1 = BinaryPrimitives.ReverseEndianness(u1);
			}//if

			Unsafe.SkipInit(out Guid result);
			ref byte dstBytes = ref Unsafe.As<Guid, byte>(ref result);
			Unsafe.WriteUnaligned(ref dstBytes, u0);
			Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstBytes, sizeof(ulong)), u1);

			GuidStruct.NormalizeLittleEndianFields(ref result);
			guid = result;
			return true;
		}//TryFromBase64Url(ReadOnlySpan<char>)

		/// <summary>Tries to convert a canonical 22-character Base64Url string to a <see cref="Guid"/>.</summary>
		/// <param name="base64Url">The Base64Url string to convert.</param>
		/// <param name="guid">When this method returns, contains the decoded <see cref="Guid"/> if successful; otherwise, <see cref="Guid.Empty"/>.</param>
		/// <returns><see langword="true"/> if <paramref name="base64Url"/> was converted successfully; otherwise, <see langword="false"/>. Does not throw.</returns>
		public static bool TryFromBase64Url([NotNullWhen(true)] this string? base64Url, out Guid guid)
		{
			if (base64Url is null)
			{
				guid = default;
				return false;
			}//if

			return TryFromBase64Url(base64Url.AsSpan(), out guid);
		}//TryFromBase64Url(string?)

		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		static int Decode4(ref char inputRef, ref byte lookupRef, nint offset)
		{
			uint c0 = Unsafe.Add(ref inputRef, offset);
			uint c1 = Unsafe.Add(ref inputRef, offset + 1);
			uint c2 = Unsafe.Add(ref inputRef, offset + 2);
			uint c3 = Unsafe.Add(ref inputRef, offset + 3);

			// Ensure all 4 chars are 7-bit ASCII (< 128) prior to indexing the 128-byte DecodeLookup table.
			if (((c0 | c1 | c2 | c3) & 0xFF80u) != 0)
				return -1;

			uint b0 = Unsafe.Add(ref lookupRef, (nint)c0);
			uint b1 = Unsafe.Add(ref lookupRef, (nint)c1);
			uint b2 = Unsafe.Add(ref lookupRef, (nint)c2);
			uint b3 = Unsafe.Add(ref lookupRef, (nint)c3);

			if ((b0 | b1 | b2 | b3) >= 64u)
				return -1;

			return (int)((b0 << 18) | (b1 << 12) | (b2 << 6) | b3);
		}//Decode4()

	}//class GuidExtensions
}//ns