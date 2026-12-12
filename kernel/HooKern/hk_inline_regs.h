/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * hk_inline_regs.h - save-set bitmaps shared by the C side and the .S stubs.
 *
 * This header is preprocessed by the compiler AND by the assembler: it deliberately
 * contains no C types and no kernel headers, so susfs_stub.S can include it without
 * pulling <linux/types.h> into an assembly translation unit.  hk_inline.h includes it
 * for the C definitions; a file that changes these values breaks both sides at once.
 */
#ifndef LKMHOOK_HK_INLINE_REGS_H
#define LKMHOOK_HK_INLINE_REGS_H

#define HK_REG_X0	(1UL << 0)
#define HK_REG_X1	(1UL << 1)
#define HK_REG_X2	(1UL << 2)
#define HK_REG_X3	(1UL << 3)
#define HK_REG_X4	(1UL << 4)
#define HK_REG_X5	(1UL << 5)
#define HK_REG_X6	(1UL << 6)
#define HK_REG_X7	(1UL << 7)
#define HK_REG_X8	(1UL << 8)
#define HK_REG_X9	(1UL << 9)
#define HK_REG_X10	(1UL << 10)
#define HK_REG_X11	(1UL << 11)
#define HK_REG_X12	(1UL << 12)
#define HK_REG_X13	(1UL << 13)
#define HK_REG_X14	(1UL << 14)
#define HK_REG_X15	(1UL << 15)
#define HK_REG_X16	(1UL << 16)
#define HK_REG_X17	(1UL << 17)
#define HK_REG_X18	(1UL << 18)
#define HK_REG_X30	(1UL << 30)

/* templates: named save sets, the only thing a stub chooses */
#define HK_SAVE_FULL		(HK_REG_X0 | HK_REG_X1 | HK_REG_X2 | HK_REG_X3 | \
				 HK_REG_X4 | HK_REG_X5 | HK_REG_X6 | HK_REG_X7 | \
				 HK_REG_X8 | HK_REG_X9 | HK_REG_X10 | HK_REG_X11 | \
				 HK_REG_X12 | HK_REG_X13 | HK_REG_X14 | HK_REG_X15 | \
				 HK_REG_X16 | HK_REG_X17 | HK_REG_X18 | HK_REG_X30)
#define HK_SAVE_C_ONLY		(HK_REG_X0 | HK_REG_X1 | HK_REG_X2 | HK_REG_X3 | \
				 HK_REG_X4 | HK_REG_X5 | HK_REG_X6 | HK_REG_X7 | \
				 HK_REG_X8 | HK_REG_X30)
#define HK_SAVE_C_AS_SHADOW	(HK_SAVE_C_ONLY | HK_REG_X18)
#define HK_SAVE_MIN		(HK_REG_X0 | HK_REG_X30)
#define HK_SAVE_MIN_AS_SHADOW	(HK_REG_X0 | HK_REG_X18 | HK_REG_X30)
#define HK_SAVE_MIN2		(HK_REG_X0 | HK_REG_X1 | HK_REG_X30)
#define HK_SAVE_MIN2_AS_SHADOW	(HK_REG_X0 | HK_REG_X1 | HK_REG_X18 | HK_REG_X30)
#define HK_SAVE_MIN3		(HK_REG_X0 | HK_REG_X1 | HK_REG_X2 | HK_REG_X30)
#define HK_SAVE_MIN3_AS_SHADOW	(HK_REG_X0 | HK_REG_X1 | HK_REG_X2 | HK_REG_X18 | HK_REG_X30)
#define HK_SAVE_MIN4		(HK_REG_X0 | HK_REG_X1 | HK_REG_X2 | HK_REG_X3 | HK_REG_X30)
#define HK_SAVE_MIN4_AS_SHADOW	(HK_REG_X0 | HK_REG_X1 | HK_REG_X2 | HK_REG_X3 | \
				 HK_REG_X18 | HK_REG_X30)
#define HK_SAVE_MIN6		(HK_REG_X0 | HK_REG_X1 | HK_REG_X2 | HK_REG_X3 | \
				 HK_REG_X4 | HK_REG_X5 | HK_REG_X30)
#define HK_SAVE_MIN6_AS_SHADOW	(HK_SAVE_MIN6 | HK_REG_X18)

#endif /* LKMHOOK_HK_INLINE_REGS_H */
