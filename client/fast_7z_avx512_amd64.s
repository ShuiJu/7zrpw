#include "textflag.h"

// func patch7zTileAVX512(tile []uint32, entries []z7PatchEntry, baseRound uint64)
// Applies all counter-byte patch entries to a pre-built 16-lane SHA-256 message tile.
TEXT ·patch7zTileAVX512(SB), NOSPLIT, $0-56
	MOVQ	tile_base+0(FP), BX
	MOVQ	entries_base+24(FP), DI
	MOVQ	entries_len+32(FP), SI
	MOVQ	baseRound+48(FP), R12
	TESTQ	SI, SI
	JE	done

loop:
	MOVL	0(DI), R8	// dstOff byte offset in tile
	MOVL	4(DI), R9	// byte-position mask
	MOVL	8(DI), R10	// round offset
	MOVL	12(DI), CX	// kShift
	ADDQ	R12, R10
	SHRQ	CX, R10
	MOVL	R10, R11
	BSWAPL	R11
	MOVL	16(DI), CX	// jShift
	SHRL	CX, R11
	ANDL	R9, R11		// contribution, broadcast-lane value
	NOTL	R9		// keep mask
	VPBROADCASTD	R11, Z0
	VPBROADCASTD	R9, Z1
	VMOVDQU32	(BX)(R8*1), Z2
	VPANDD	Z1, Z2, Z2
	VPORD	Z0, Z2, Z2
	VMOVDQU32	Z2, (BX)(R8*1)
	ADDQ	$20, DI
	DECQ	SI
	JNZ	loop

done:
	VZEROUPPER
	RET

// func patch7zTileAVX2(tile []uint32, entries []z7PatchEntry, baseRound uint64)
// Applies all counter-byte patch entries to a pre-built 8-lane SHA-256 message tile.
TEXT ·patch7zTileAVX2(SB), NOSPLIT, $0-56
	MOVQ	tile_base+0(FP), BX
	MOVQ	entries_base+24(FP), DI
	MOVQ	entries_len+32(FP), SI
	MOVQ	baseRound+48(FP), R12
	TESTQ	SI, SI
	JE	done

loop:
	MOVL	0(DI), R8	// dstOff byte offset in tile
	MOVL	4(DI), R9	// byte-position mask
	MOVL	8(DI), R10	// round offset
	MOVL	12(DI), CX	// kShift
	ADDQ	R12, R10
	SHRQ	CX, R10
	MOVL	R10, R11
	BSWAPL	R11
	MOVL	16(DI), CX	// jShift
	SHRL	CX, R11
	ANDL	R9, R11		// contribution, broadcast-lane value
	NOTL	R9		// keep mask
	VMOVD	R11, X0
	VPBROADCASTD	X0, Y0
	VMOVD	R9, X1
	VPBROADCASTD	X1, Y1
	VMOVDQU	(BX)(R8*1), Y2
	VPAND	Y1, Y2, Y2
	VPOR	Y0, Y2, Y2
	VMOVDQU	Y2, (BX)(R8*1)
	ADDQ	$20, DI
	DECQ	SI
	JNZ	loop

done:
	VZEROUPPER
	RET
