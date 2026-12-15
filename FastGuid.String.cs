using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace SecurityDriven
{
	public static partial class FastGuid
	{
		// Copyright (c) 2026 Stan Drapkin
		// LICENSE: https://github.com/sdrapkin/SecurityDriven.FastGuid

		/// <summary>Generates cryptographically strong, unbiased random text strings using Base16, Base32, Crockford Base32, Base64, Base64Url, or decimal digit alphabets.</summary>
		public static class StringGen
		{
			// RFC 4648 & Crockford alphabets
			const string Base16 = "0123456789ABCDEF";
			const string Base32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
			const string Base32c = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; // Crockford Base32
			const string Base64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
			const string Base64Url = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

			// Repeat power-of-2 alphabets to 256 chars so any random byte [0..255] maps directly
			// without bias (256 % alphabet.Length == 0) and without a bitmask instruction.
			const string Base16_256 =
				Base16 + Base16 + Base16 + Base16 +
				Base16 + Base16 + Base16 + Base16 +
				Base16 + Base16 + Base16 + Base16 +
				Base16 + Base16 + Base16 + Base16;

			const string Base32_256 =
				Base32 + Base32 + Base32 + Base32 +
				Base32 + Base32 + Base32 + Base32;

			const string Base32c_256 =
				Base32c + Base32c + Base32c + Base32c +
				Base32c + Base32c + Base32c + Base32c;

			const string Base64_256 = Base64 + Base64 + Base64 + Base64;
			const string Base64Url_256 = Base64Url + Base64Url + Base64Url + Base64Url;

			static string TextAlphabet256(int length, string alphabet256) =>
				string.Create(length, alphabet256,
					static (charSpan, _alphabet256) =>
					{
						// charSpan occupies 2*N bytes [0 .. 2N-1]. Slice the upper half [N .. 2N-1] as our N-byte random scratch buffer.
						// Forward iteration (i = 0 .. N-1) reads byte [N + i] before writing char [i] (bytes [2i .. 2i+1]).
						// Because 2i + 1 < N + (i + 1) for all i < N, writes never clobber unread bytes, and all N random scratch
						// bytes are completely overwritten by output chars upon completion (zero stack allocation, self-wiping).
						Span<byte> byteSpan = MemoryMarshal.AsBytes(charSpan).Slice(charSpan.Length);
						FastGuid.Fill(byteSpan);

						// Establish direct zero-bounds references
						ref char charSpan0Ref = ref MemoryMarshal.GetReference(charSpan);
						ref byte byteSpan0Ref = ref MemoryMarshal.GetReference(byteSpan);
						ref char alphabet256Span0Ref = ref MemoryMarshal.GetReference(_alphabet256.AsSpan());

						nint len = charSpan.Length;
						for (nint i = 0; i < len; ++i)
						{
							// charSpan[i] = _alphabet256[byteSpan[i]];
							Unsafe.Add(ref charSpan0Ref, i) = Unsafe.Add(
								ref alphabet256Span0Ref,
								(nint)Unsafe.Add(ref byteSpan0Ref, i)); // strips out JIT-inserted bound-checks and 32->64 sign extensions
						}//for
					});

			/// <summary>Generates a random text string using the RFC 4648 Base16 (uppercase hex) alphabet.</summary>
			/// <param name="length">The length of the string to generate.</param>
			/// <exception cref="ArgumentOutOfRangeException"><paramref name="length"/> is negative.</exception>
			public static string Text16(int length) => TextAlphabet256(length, Base16_256);

			/// <summary>Generates a random text string using the RFC 4648 Base32 alphabet.</summary>
			/// <param name="length">The length of the string to generate.</param>
			/// <exception cref="ArgumentOutOfRangeException"><paramref name="length"/> is negative.</exception>
			public static string Text32(int length) => TextAlphabet256(length, Base32_256);

			/// <summary>Generates a random text string using the Crockford Base32 alphabet.</summary>
			/// <param name="length">The length of the string to generate.</param>
			/// <exception cref="ArgumentOutOfRangeException"><paramref name="length"/> is negative.</exception>
			public static string Text32c(int length) => TextAlphabet256(length, Base32c_256);

			/// <summary>Generates a random text string using the RFC 4648 Base64 alphabet.</summary>
			/// <param name="length">The length of the string to generate.</param>
			/// <exception cref="ArgumentOutOfRangeException"><paramref name="length"/> is negative.</exception>
			public static string Text64(int length) => TextAlphabet256(length, Base64_256);

			/// <summary>Generates a random text string using the RFC 4648 Base64Url alphabet.</summary>
			/// <param name="length">The length of the string to generate.</param>
			/// <exception cref="ArgumentOutOfRangeException"><paramref name="length"/> is negative.</exception>
			public static string Text64Url(int length) => TextAlphabet256(length, Base64Url_256);

			/* TextDigits is implemented separately since 250
			 * is the largest multiple of 10 that fits in a byte,
			 * ensuring unbiased generation by rejecting only
			 * 6 out of 256 byte values (2.34% rejection rate). */

			const string Digits10 = "0123456789";
			const string Digits10_250 =
				Digits10 + Digits10 + Digits10 + Digits10 + Digits10 +
				Digits10 + Digits10 + Digits10 + Digits10 + Digits10 +
				Digits10 + Digits10 + Digits10 + Digits10 + Digits10 +
				Digits10 + Digits10 + Digits10 + Digits10 + Digits10 +
				Digits10 + Digits10 + Digits10 + Digits10 + Digits10; // 250 chars

			/// <summary>Generates an unbiased random decimal digit string ('0'–'9').</summary>
			/// <param name="length">The length of the digit string to generate.</param>
			/// <exception cref="ArgumentOutOfRangeException"><paramref name="length"/> is negative.</exception>
			public static string TextDigits(int length) =>
				string.Create(length, Digits10_250, static (charSpan, _digits10_250) =>
				{
					const int BYTESPAN_LEN = 64; // max 4 Guid slots per batch
					Span<byte> rawBuffer = stackalloc byte[BYTESPAN_LEN];

					// FastGuid.Fill consumes 16-byte Guid quanta. Requesting (remaining + 2) rounded up to a 16-byte
					// multiple (capped at 64) provides rejection cushion at zero extra Guid-slot cost, while consuming
					// only 1 Guid (16 bytes) instead of 4 Guids (64 bytes) for common OTP/PIN lengths (length <= 14).
					int totalChars = charSpan.Length;
					int firstFillLen = Math.Min(BYTESPAN_LEN, (totalChars + 17) & ~15);
					int currentFillLen = firstFillLen;
					FastGuid.Fill(rawBuffer.Slice(0, currentFillLen));

					ref char charSpan0Ref = ref MemoryMarshal.GetReference(charSpan);
					ref byte byteSpan0Ref = ref MemoryMarshal.GetReference(rawBuffer);
					ref char digits10_250Span0Ref = ref MemoryMarshal.GetReference(_digits10_250.AsSpan());

					nint byteIdx = 0;
					nint charIdx = 0;
					nint targetLen = totalChars;

					while (charIdx < targetLen)
					{
						if (byteIdx == currentFillLen)
						{
							int remaining = (int)(targetLen - charIdx);
							currentFillLen = Math.Min(BYTESPAN_LEN, (remaining + 17) & ~15);
							FastGuid.Fill(rawBuffer.Slice(0, currentFillLen));
							byteIdx = 0;
						}//if

						byte b = Unsafe.Add(ref byteSpan0Ref, byteIdx++);
						if (b < 250)
							Unsafe.Add(ref charSpan0Ref, charIdx++) = Unsafe.Add(ref digits10_250Span0Ref, (nint)b);
					}//while

					// currentFillLen is monotonically non-increasing, so [0 .. firstFillLen) covers all stack bytes touched.
					CryptographicOperations.ZeroMemory(rawBuffer.Slice(0, firstFillLen));
				});
		}//static class StringGen
	}//class FastGuid
}//ns