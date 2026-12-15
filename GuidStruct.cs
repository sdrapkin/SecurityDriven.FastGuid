using System;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace SecurityDriven
{
	// Copyright (c) 2026 Stan Drapkin
	// LICENSE: https://github.com/sdrapkin/SecurityDriven.FastGuid

	/// <summary>
	/// Mirrors <see cref="Guid"/>'s exact sequential field layout across all CLR platforms (16 bytes, 4-byte aligned).
	/// </summary>
	[StructLayout(LayoutKind.Sequential)]
	internal struct GuidStruct
	{
		public uint a;
		public ushort b;
		public ushort c;
		public byte d;
		public byte e;
		public byte f;
		public byte g;
		public byte h;
		public byte i;
		public byte j;
		public byte k;

		/// <summary>Reinterprets a <see cref="Guid"/> reference as a mutable <see cref="GuidStruct"/> reference.</summary>
		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		public static ref GuidStruct AsRef(ref Guid guid) =>
			ref Unsafe.As<Guid, GuidStruct>(ref guid);

		/// <summary>Returns a <see cref="Guid"/> with all 128 bits set to 1, materialized directly in registers.</summary>
		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		public static Guid CreateAllBitsSet()
		{
			Unsafe.SkipInit(out Guid guid);
			ref ulong u64 = ref Unsafe.As<Guid, ulong>(ref guid);
			u64 = ulong.MaxValue;
			Unsafe.Add(ref u64, 1) = ulong.MaxValue;
			return guid;
		}//CreateAllBitsSet()

		/// <summary>
		/// Converts <see cref="Guid"/> integer fields (<see cref="a"/>, <see cref="b"/>, <see cref="c"/>) between native memory layout
		/// and canonical <see cref="Guid.ToByteArray()"/> little-endian byte order. Compiles to a no-op on little-endian CPUs.
		/// </summary>
		[MethodImpl(MethodImplOptions.AggressiveInlining)]
		public static void NormalizeLittleEndianFields(ref Guid guid)
		{
			if (!BitConverter.IsLittleEndian)
			{
				ref GuidStruct layout = ref Unsafe.As<Guid, GuidStruct>(ref guid);
				layout.a = BinaryPrimitives.ReverseEndianness(layout.a);
				layout.b = BinaryPrimitives.ReverseEndianness(layout.b);
				layout.c = BinaryPrimitives.ReverseEndianness(layout.c);
			}//if
		}//NormalizeLittleEndianFields()
	}//struct GuidStruct
}//ns