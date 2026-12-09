/* embedded_types - ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file embed_dispatch_layout.h
 * @brief Compile-time assertions that a struct of function pointers holds its members at
 *        consecutive slots, with no padding between them and no member of another type.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-08-30
 *
 * @note This header finds two mistakes, and a call site shows neither. A member added to the struct
 *       but not to the list moves each member below it off its slot. Padding between two members
 *       does the same, with no edit to the list.
 * @note The preprocessor has no loop. Each count of members needs its own line. For that reason, the
 *       family below goes up to twenty-four.
 */
#ifndef EMBED_DISPATCH_LAYOUT_H
#define EMBED_DISPATCH_LAYOUT_H

#include <stddef.h>

#include "embed_compiler_directives.h"

EMBED_BEGIN_DECLS

/**
 * @brief Expands to sizeof(void (*)(void)).
 *
 * @note A slot index times this gives a byte offset. sizeof(void *) would be wrong here. Code and
 *       data pointers differ in width on some targets.
 */
#define EMBED_FUNCTION_POINTER_BYTES (sizeof(void (*)(void)))

/**
 * @brief Asserts one member sits at a given dispatch slot.
 *
 * @param[in] Table_  Struct type passed to offsetof.
 * @param[in] member_ Member name passed to offsetof.
 * @param[in] slot_   Index, cast to size_t and multiplied by EMBED_FUNCTION_POINTER_BYTES.
 * @note Each EMBED_TABLE_SLOTS_N line below expands to this one check.
 * @note The assertion message holds Table_, member_, and slot_ as strings. A failure names the
 *       table, the member, and the index where the member should be.
 */
#define EMBED_TABLE_SLOT(Table_, member_, slot_)                                                                       \
    EMBED_STATIC_ASSERT(offsetof(Table_, member_) == (size_t)(slot_) * EMBED_FUNCTION_POINTER_BYTES,                   \
                        #Table_ "." #member_ " is not at dispatch slot " #slot_)

/**
 * @brief Asserts one member sits at slot 0.
 *
 * @param[in] Table_   Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_ The single member's name, at slot 0.
 * @note Every longer line in the family expands down to this one. This line calls only
 *       EMBED_TABLE_SLOT.
 */
#define EMBED_TABLE_SLOTS_1(Table_, member1_) EMBED_TABLE_SLOT(Table_, member1_, 0);

/**
 * @brief Asserts two members sit at consecutive slots from 0.
 *
 * @param[in] Table_   Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_ Member at slot 0.
 * @param[in] member2_ Member at slot 1.
 * @note Every longer line in the family works the same way. It expands the line one shorter, then
 *       asserts the next index.
 */
#define EMBED_TABLE_SLOTS_2(Table_, member1_, member2_)                                                                \
    EMBED_TABLE_SLOTS_1(Table_, member1_) EMBED_TABLE_SLOT(Table_, member2_, 1);

/**
 * @brief Asserts three members sit at consecutive slots from 0.
 *
 * @param[in] Table_   Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_ Member at slot 0.
 * @param[in] member2_ Member at slot 1.
 * @param[in] member3_ Member at slot 2, asserted after EMBED_TABLE_SLOTS_2 covers the first two.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with three members.
 */
#define EMBED_TABLE_SLOTS_3(Table_, member1_, member2_, member3_)                                                      \
    EMBED_TABLE_SLOTS_2(Table_, member1_, member2_) EMBED_TABLE_SLOT(Table_, member3_, 2);

/**
 * @brief Asserts four members sit at consecutive slots from 0.
 *
 * @param[in] Table_   Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_ Member at slot 0.
 * @param[in] member2_ Member at slot 1.
 * @param[in] member3_ Member at slot 2.
 * @param[in] member4_ Member at slot 3, asserted after EMBED_TABLE_SLOTS_3 covers the first three.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with four members.
 */
#define EMBED_TABLE_SLOTS_4(Table_, member1_, member2_, member3_, member4_)                                            \
    EMBED_TABLE_SLOTS_3(Table_, member1_, member2_, member3_) EMBED_TABLE_SLOT(Table_, member4_, 3);

/**
 * @brief Asserts five members sit at consecutive slots from 0.
 *
 * @param[in] Table_   Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_ Member at slot 0.
 * @param[in] member2_ Member at slot 1.
 * @param[in] member3_ Member at slot 2.
 * @param[in] member4_ Member at slot 3.
 * @param[in] member5_ Member at slot 4, asserted after EMBED_TABLE_SLOTS_4 covers the first four.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with five members.
 */
#define EMBED_TABLE_SLOTS_5(Table_, member1_, member2_, member3_, member4_, member5_)                                  \
    EMBED_TABLE_SLOTS_4(Table_, member1_, member2_, member3_, member4_) EMBED_TABLE_SLOT(Table_, member5_, 4);

/**
 * @brief Asserts six members sit at consecutive slots from 0.
 *
 * @param[in] Table_   Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_ Member at slot 0.
 * @param[in] member2_ Member at slot 1.
 * @param[in] member3_ Member at slot 2.
 * @param[in] member4_ Member at slot 3.
 * @param[in] member5_ Member at slot 4.
 * @param[in] member6_ Member at slot 5, asserted after EMBED_TABLE_SLOTS_5 covers the first five.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with six members.
 */
#define EMBED_TABLE_SLOTS_6(Table_, member1_, member2_, member3_, member4_, member5_, member6_)                        \
    EMBED_TABLE_SLOTS_5(Table_, member1_, member2_, member3_, member4_, member5_)                                      \
    EMBED_TABLE_SLOT(Table_, member6_, 5);

/**
 * @brief Asserts seven members sit at consecutive slots from 0.
 *
 * @param[in] Table_   Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_ Member at slot 0.
 * @param[in] member2_ Member at slot 1.
 * @param[in] member3_ Member at slot 2.
 * @param[in] member4_ Member at slot 3.
 * @param[in] member5_ Member at slot 4.
 * @param[in] member6_ Member at slot 5.
 * @param[in] member7_ Member at slot 6, asserted after EMBED_TABLE_SLOTS_6 covers the first six.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with seven members.
 */
#define EMBED_TABLE_SLOTS_7(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_)              \
    EMBED_TABLE_SLOTS_6(Table_, member1_, member2_, member3_, member4_, member5_, member6_)                            \
    EMBED_TABLE_SLOT(Table_, member7_, 6);

/**
 * @brief Asserts eight members sit at consecutive slots from 0.
 *
 * @param[in] Table_   Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_ Member at slot 0.
 * @param[in] member2_ Member at slot 1.
 * @param[in] member3_ Member at slot 2.
 * @param[in] member4_ Member at slot 3.
 * @param[in] member5_ Member at slot 4.
 * @param[in] member6_ Member at slot 5.
 * @param[in] member7_ Member at slot 6.
 * @param[in] member8_ Member at slot 7, asserted after EMBED_TABLE_SLOTS_7 covers the first seven.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with eight members.
 */
#define EMBED_TABLE_SLOTS_8(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_)    \
    EMBED_TABLE_SLOTS_7(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_)                  \
    EMBED_TABLE_SLOT(Table_, member8_, 7);

/**
 * @brief Asserts nine members sit at consecutive slots from 0.
 *
 * @param[in] Table_   Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_ Member at slot 0.
 * @param[in] member2_ Member at slot 1.
 * @param[in] member3_ Member at slot 2.
 * @param[in] member4_ Member at slot 3.
 * @param[in] member5_ Member at slot 4.
 * @param[in] member6_ Member at slot 5.
 * @param[in] member7_ Member at slot 6.
 * @param[in] member8_ Member at slot 7.
 * @param[in] member9_ Member at slot 8, asserted after EMBED_TABLE_SLOTS_8 covers the first eight.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with nine members.
 */
#define EMBED_TABLE_SLOTS_9(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,    \
                            member9_)                                                                                  \
    EMBED_TABLE_SLOTS_8(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_)        \
    EMBED_TABLE_SLOT(Table_, member9_, 8);

/**
 * @brief Asserts ten members sit at consecutive slots from 0.
 *
 * @param[in] Table_    Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_  Member at slot 0.
 * @param[in] member2_  Member at slot 1.
 * @param[in] member3_  Member at slot 2.
 * @param[in] member4_  Member at slot 3.
 * @param[in] member5_  Member at slot 4.
 * @param[in] member6_  Member at slot 5.
 * @param[in] member7_  Member at slot 6.
 * @param[in] member8_  Member at slot 7.
 * @param[in] member9_  Member at slot 8.
 * @param[in] member10_ Member at slot 9, asserted after EMBED_TABLE_SLOTS_9 covers the first nine.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with ten members.
 */
#define EMBED_TABLE_SLOTS_10(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,   \
                             member9_, member10_)                                                                      \
    EMBED_TABLE_SLOTS_9(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,        \
                        member9_)                                                                                      \
    EMBED_TABLE_SLOT(Table_, member10_, 9);

/**
 * @brief Asserts eleven members sit at consecutive slots from 0.
 *
 * @param[in] Table_    Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_  Member at slot 0.
 * @param[in] member2_  Member at slot 1.
 * @param[in] member3_  Member at slot 2.
 * @param[in] member4_  Member at slot 3.
 * @param[in] member5_  Member at slot 4.
 * @param[in] member6_  Member at slot 5.
 * @param[in] member7_  Member at slot 6.
 * @param[in] member8_  Member at slot 7.
 * @param[in] member9_  Member at slot 8.
 * @param[in] member10_ Member at slot 9.
 * @param[in] member11_ Member at slot 10, asserted after EMBED_TABLE_SLOTS_10 covers the first ten.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with eleven members.
 */
#define EMBED_TABLE_SLOTS_11(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,   \
                             member9_, member10_, member11_)                                                           \
    EMBED_TABLE_SLOTS_10(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,       \
                         member9_, member10_)                                                                          \
    EMBED_TABLE_SLOT(Table_, member11_, 10);

/**
 * @brief Asserts twelve members sit at consecutive slots from 0.
 *
 * @param[in] Table_    Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_  Member at slot 0.
 * @param[in] member2_  Member at slot 1.
 * @param[in] member3_  Member at slot 2.
 * @param[in] member4_  Member at slot 3.
 * @param[in] member5_  Member at slot 4.
 * @param[in] member6_  Member at slot 5.
 * @param[in] member7_  Member at slot 6.
 * @param[in] member8_  Member at slot 7.
 * @param[in] member9_  Member at slot 8.
 * @param[in] member10_ Member at slot 9.
 * @param[in] member11_ Member at slot 10.
 * @param[in] member12_ Member at slot 11, asserted after EMBED_TABLE_SLOTS_11 covers the first eleven.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with twelve members.
 */
#define EMBED_TABLE_SLOTS_12(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,   \
                             member9_, member10_, member11_, member12_)                                                \
    EMBED_TABLE_SLOTS_11(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,       \
                         member9_, member10_, member11_)                                                               \
    EMBED_TABLE_SLOT(Table_, member12_, 11);

/**
 * @brief Asserts thirteen members sit at consecutive slots from 0.
 *
 * @param[in] Table_    Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_  Member at slot 0.
 * @param[in] member2_  Member at slot 1.
 * @param[in] member3_  Member at slot 2.
 * @param[in] member4_  Member at slot 3.
 * @param[in] member5_  Member at slot 4.
 * @param[in] member6_  Member at slot 5.
 * @param[in] member7_  Member at slot 6.
 * @param[in] member8_  Member at slot 7.
 * @param[in] member9_  Member at slot 8.
 * @param[in] member10_ Member at slot 9.
 * @param[in] member11_ Member at slot 10.
 * @param[in] member12_ Member at slot 11.
 * @param[in] member13_ Member at slot 12, asserted after EMBED_TABLE_SLOTS_12 covers the first twelve.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with thirteen members.
 */
#define EMBED_TABLE_SLOTS_13(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,   \
                             member9_, member10_, member11_, member12_, member13_)                                     \
    EMBED_TABLE_SLOTS_12(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,       \
                         member9_, member10_, member11_, member12_)                                                    \
    EMBED_TABLE_SLOT(Table_, member13_, 12);

/**
 * @brief Asserts fourteen members sit at consecutive slots from 0.
 *
 * @param[in] Table_    Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_  Member at slot 0.
 * @param[in] member2_  Member at slot 1.
 * @param[in] member3_  Member at slot 2.
 * @param[in] member4_  Member at slot 3.
 * @param[in] member5_  Member at slot 4.
 * @param[in] member6_  Member at slot 5.
 * @param[in] member7_  Member at slot 6.
 * @param[in] member8_  Member at slot 7.
 * @param[in] member9_  Member at slot 8.
 * @param[in] member10_ Member at slot 9.
 * @param[in] member11_ Member at slot 10.
 * @param[in] member12_ Member at slot 11.
 * @param[in] member13_ Member at slot 12.
 * @param[in] member14_ Member at slot 13, asserted after EMBED_TABLE_SLOTS_13 covers the first thirteen.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with fourteen members.
 */
#define EMBED_TABLE_SLOTS_14(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,   \
                             member9_, member10_, member11_, member12_, member13_, member14_)                          \
    EMBED_TABLE_SLOTS_13(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,       \
                         member9_, member10_, member11_, member12_, member13_)                                         \
    EMBED_TABLE_SLOT(Table_, member14_, 13);

/**
 * @brief Asserts fifteen members sit at consecutive slots from 0.
 *
 * @param[in] Table_    Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_  Member at slot 0.
 * @param[in] member2_  Member at slot 1.
 * @param[in] member3_  Member at slot 2.
 * @param[in] member4_  Member at slot 3.
 * @param[in] member5_  Member at slot 4.
 * @param[in] member6_  Member at slot 5.
 * @param[in] member7_  Member at slot 6.
 * @param[in] member8_  Member at slot 7.
 * @param[in] member9_  Member at slot 8.
 * @param[in] member10_ Member at slot 9.
 * @param[in] member11_ Member at slot 10.
 * @param[in] member12_ Member at slot 11.
 * @param[in] member13_ Member at slot 12.
 * @param[in] member14_ Member at slot 13.
 * @param[in] member15_ Member at slot 14, asserted after EMBED_TABLE_SLOTS_14 covers the first fourteen.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with fifteen members.
 */
#define EMBED_TABLE_SLOTS_15(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,   \
                             member9_, member10_, member11_, member12_, member13_, member14_, member15_)               \
    EMBED_TABLE_SLOTS_14(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,       \
                         member9_, member10_, member11_, member12_, member13_, member14_)                              \
    EMBED_TABLE_SLOT(Table_, member15_, 14);

/**
 * @brief Asserts sixteen members sit at consecutive slots from 0.
 *
 * @param[in] Table_    Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_  Member at slot 0.
 * @param[in] member2_  Member at slot 1.
 * @param[in] member3_  Member at slot 2.
 * @param[in] member4_  Member at slot 3.
 * @param[in] member5_  Member at slot 4.
 * @param[in] member6_  Member at slot 5.
 * @param[in] member7_  Member at slot 6.
 * @param[in] member8_  Member at slot 7.
 * @param[in] member9_  Member at slot 8.
 * @param[in] member10_ Member at slot 9.
 * @param[in] member11_ Member at slot 10.
 * @param[in] member12_ Member at slot 11.
 * @param[in] member13_ Member at slot 12.
 * @param[in] member14_ Member at slot 13.
 * @param[in] member15_ Member at slot 14.
 * @param[in] member16_ Member at slot 15, asserted after EMBED_TABLE_SLOTS_15 covers the first fifteen.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with sixteen members.
 */
#define EMBED_TABLE_SLOTS_16(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,   \
                             member9_, member10_, member11_, member12_, member13_, member14_, member15_, member16_)    \
    EMBED_TABLE_SLOTS_15(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,       \
                         member9_, member10_, member11_, member12_, member13_, member14_, member15_)                   \
    EMBED_TABLE_SLOT(Table_, member16_, 15);

/**
 * @brief Asserts seventeen members sit at consecutive slots from 0.
 *
 * @param[in] Table_    Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_  Member at slot 0.
 * @param[in] member2_  Member at slot 1.
 * @param[in] member3_  Member at slot 2.
 * @param[in] member4_  Member at slot 3.
 * @param[in] member5_  Member at slot 4.
 * @param[in] member6_  Member at slot 5.
 * @param[in] member7_  Member at slot 6.
 * @param[in] member8_  Member at slot 7.
 * @param[in] member9_  Member at slot 8.
 * @param[in] member10_ Member at slot 9.
 * @param[in] member11_ Member at slot 10.
 * @param[in] member12_ Member at slot 11.
 * @param[in] member13_ Member at slot 12.
 * @param[in] member14_ Member at slot 13.
 * @param[in] member15_ Member at slot 14.
 * @param[in] member16_ Member at slot 15.
 * @param[in] member17_ Member at slot 16, asserted after EMBED_TABLE_SLOTS_16 covers the first sixteen.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with seventeen members.
 */
#define EMBED_TABLE_SLOTS_17(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,   \
                             member9_, member10_, member11_, member12_, member13_, member14_, member15_, member16_,    \
                             member17_)                                                                                \
    EMBED_TABLE_SLOTS_16(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,       \
                         member9_, member10_, member11_, member12_, member13_, member14_, member15_, member16_)        \
    EMBED_TABLE_SLOT(Table_, member17_, 16);

/**
 * @brief Asserts eighteen members sit at consecutive slots from 0.
 *
 * @param[in] Table_    Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_  Member at slot 0.
 * @param[in] member2_  Member at slot 1.
 * @param[in] member3_  Member at slot 2.
 * @param[in] member4_  Member at slot 3.
 * @param[in] member5_  Member at slot 4.
 * @param[in] member6_  Member at slot 5.
 * @param[in] member7_  Member at slot 6.
 * @param[in] member8_  Member at slot 7.
 * @param[in] member9_  Member at slot 8.
 * @param[in] member10_ Member at slot 9.
 * @param[in] member11_ Member at slot 10.
 * @param[in] member12_ Member at slot 11.
 * @param[in] member13_ Member at slot 12.
 * @param[in] member14_ Member at slot 13.
 * @param[in] member15_ Member at slot 14.
 * @param[in] member16_ Member at slot 15.
 * @param[in] member17_ Member at slot 16.
 * @param[in] member18_ Member at slot 17, asserted after EMBED_TABLE_SLOTS_17 covers the first seventeen.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with eighteen members.
 */
#define EMBED_TABLE_SLOTS_18(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,   \
                             member9_, member10_, member11_, member12_, member13_, member14_, member15_, member16_,    \
                             member17_, member18_)                                                                     \
    EMBED_TABLE_SLOTS_17(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,       \
                         member9_, member10_, member11_, member12_, member13_, member14_, member15_, member16_,        \
                         member17_)                                                                                    \
    EMBED_TABLE_SLOT(Table_, member18_, 17);

/**
 * @brief Asserts nineteen members sit at consecutive slots from 0.
 *
 * @param[in] Table_    Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_  Member at slot 0.
 * @param[in] member2_  Member at slot 1.
 * @param[in] member3_  Member at slot 2.
 * @param[in] member4_  Member at slot 3.
 * @param[in] member5_  Member at slot 4.
 * @param[in] member6_  Member at slot 5.
 * @param[in] member7_  Member at slot 6.
 * @param[in] member8_  Member at slot 7.
 * @param[in] member9_  Member at slot 8.
 * @param[in] member10_ Member at slot 9.
 * @param[in] member11_ Member at slot 10.
 * @param[in] member12_ Member at slot 11.
 * @param[in] member13_ Member at slot 12.
 * @param[in] member14_ Member at slot 13.
 * @param[in] member15_ Member at slot 14.
 * @param[in] member16_ Member at slot 15.
 * @param[in] member17_ Member at slot 16.
 * @param[in] member18_ Member at slot 17.
 * @param[in] member19_ Member at slot 18, asserted after EMBED_TABLE_SLOTS_18 covers the first eighteen.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with nineteen members.
 */
#define EMBED_TABLE_SLOTS_19(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,   \
                             member9_, member10_, member11_, member12_, member13_, member14_, member15_, member16_,    \
                             member17_, member18_, member19_)                                                          \
    EMBED_TABLE_SLOTS_18(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,       \
                         member9_, member10_, member11_, member12_, member13_, member14_, member15_, member16_,        \
                         member17_, member18_)                                                                         \
    EMBED_TABLE_SLOT(Table_, member19_, 18);

/**
 * @brief Asserts twenty members sit at consecutive slots from 0.
 *
 * @param[in] Table_    Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_  Member at slot 0.
 * @param[in] member2_  Member at slot 1.
 * @param[in] member3_  Member at slot 2.
 * @param[in] member4_  Member at slot 3.
 * @param[in] member5_  Member at slot 4.
 * @param[in] member6_  Member at slot 5.
 * @param[in] member7_  Member at slot 6.
 * @param[in] member8_  Member at slot 7.
 * @param[in] member9_  Member at slot 8.
 * @param[in] member10_ Member at slot 9.
 * @param[in] member11_ Member at slot 10.
 * @param[in] member12_ Member at slot 11.
 * @param[in] member13_ Member at slot 12.
 * @param[in] member14_ Member at slot 13.
 * @param[in] member15_ Member at slot 14.
 * @param[in] member16_ Member at slot 15.
 * @param[in] member17_ Member at slot 16.
 * @param[in] member18_ Member at slot 17.
 * @param[in] member19_ Member at slot 18.
 * @param[in] member20_ Member at slot 19, asserted after EMBED_TABLE_SLOTS_19 covers the first nineteen.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with twenty members.
 */
#define EMBED_TABLE_SLOTS_20(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,   \
                             member9_, member10_, member11_, member12_, member13_, member14_, member15_, member16_,    \
                             member17_, member18_, member19_, member20_)                                               \
    EMBED_TABLE_SLOTS_19(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,       \
                         member9_, member10_, member11_, member12_, member13_, member14_, member15_, member16_,        \
                         member17_, member18_, member19_)                                                              \
    EMBED_TABLE_SLOT(Table_, member20_, 19);

/**
 * @brief Asserts twenty-one members sit at consecutive slots from 0.
 *
 * @param[in] Table_    Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_  Member at slot 0.
 * @param[in] member2_  Member at slot 1.
 * @param[in] member3_  Member at slot 2.
 * @param[in] member4_  Member at slot 3.
 * @param[in] member5_  Member at slot 4.
 * @param[in] member6_  Member at slot 5.
 * @param[in] member7_  Member at slot 6.
 * @param[in] member8_  Member at slot 7.
 * @param[in] member9_  Member at slot 8.
 * @param[in] member10_ Member at slot 9.
 * @param[in] member11_ Member at slot 10.
 * @param[in] member12_ Member at slot 11.
 * @param[in] member13_ Member at slot 12.
 * @param[in] member14_ Member at slot 13.
 * @param[in] member15_ Member at slot 14.
 * @param[in] member16_ Member at slot 15.
 * @param[in] member17_ Member at slot 16.
 * @param[in] member18_ Member at slot 17.
 * @param[in] member19_ Member at slot 18.
 * @param[in] member20_ Member at slot 19.
 * @param[in] member21_ Member at slot 20, asserted after EMBED_TABLE_SLOTS_20 covers the first twenty.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with twenty-one members.
 */
#define EMBED_TABLE_SLOTS_21(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,   \
                             member9_, member10_, member11_, member12_, member13_, member14_, member15_, member16_,    \
                             member17_, member18_, member19_, member20_, member21_)                                    \
    EMBED_TABLE_SLOTS_20(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,       \
                         member9_, member10_, member11_, member12_, member13_, member14_, member15_, member16_,        \
                         member17_, member18_, member19_, member20_)                                                   \
    EMBED_TABLE_SLOT(Table_, member21_, 20);

/**
 * @brief Asserts twenty-two members sit at consecutive slots from 0.
 *
 * @param[in] Table_    Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_  Member at slot 0.
 * @param[in] member2_  Member at slot 1.
 * @param[in] member3_  Member at slot 2.
 * @param[in] member4_  Member at slot 3.
 * @param[in] member5_  Member at slot 4.
 * @param[in] member6_  Member at slot 5.
 * @param[in] member7_  Member at slot 6.
 * @param[in] member8_  Member at slot 7.
 * @param[in] member9_  Member at slot 8.
 * @param[in] member10_ Member at slot 9.
 * @param[in] member11_ Member at slot 10.
 * @param[in] member12_ Member at slot 11.
 * @param[in] member13_ Member at slot 12.
 * @param[in] member14_ Member at slot 13.
 * @param[in] member15_ Member at slot 14.
 * @param[in] member16_ Member at slot 15.
 * @param[in] member17_ Member at slot 16.
 * @param[in] member18_ Member at slot 17.
 * @param[in] member19_ Member at slot 18.
 * @param[in] member20_ Member at slot 19.
 * @param[in] member21_ Member at slot 20.
 * @param[in] member22_ Member at slot 21, asserted after EMBED_TABLE_SLOTS_21 covers the first twenty-one.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with twenty-two members.
 */
#define EMBED_TABLE_SLOTS_22(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,   \
                             member9_, member10_, member11_, member12_, member13_, member14_, member15_, member16_,    \
                             member17_, member18_, member19_, member20_, member21_, member22_)                         \
    EMBED_TABLE_SLOTS_21(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,       \
                         member9_, member10_, member11_, member12_, member13_, member14_, member15_, member16_,        \
                         member17_, member18_, member19_, member20_, member21_)                                        \
    EMBED_TABLE_SLOT(Table_, member22_, 21);

/**
 * @brief Asserts twenty-three members sit at consecutive slots from 0.
 *
 * @param[in] Table_    Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_  Member at slot 0.
 * @param[in] member2_  Member at slot 1.
 * @param[in] member3_  Member at slot 2.
 * @param[in] member4_  Member at slot 3.
 * @param[in] member5_  Member at slot 4.
 * @param[in] member6_  Member at slot 5.
 * @param[in] member7_  Member at slot 6.
 * @param[in] member8_  Member at slot 7.
 * @param[in] member9_  Member at slot 8.
 * @param[in] member10_ Member at slot 9.
 * @param[in] member11_ Member at slot 10.
 * @param[in] member12_ Member at slot 11.
 * @param[in] member13_ Member at slot 12.
 * @param[in] member14_ Member at slot 13.
 * @param[in] member15_ Member at slot 14.
 * @param[in] member16_ Member at slot 15.
 * @param[in] member17_ Member at slot 16.
 * @param[in] member18_ Member at slot 17.
 * @param[in] member19_ Member at slot 18.
 * @param[in] member20_ Member at slot 19.
 * @param[in] member21_ Member at slot 20.
 * @param[in] member22_ Member at slot 21.
 * @param[in] member23_ Member at slot 22, asserted after EMBED_TABLE_SLOTS_22 covers the first twenty-two.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with twenty-three members.
 */
#define EMBED_TABLE_SLOTS_23(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,   \
                             member9_, member10_, member11_, member12_, member13_, member14_, member15_, member16_,    \
                             member17_, member18_, member19_, member20_, member21_, member22_, member23_)              \
    EMBED_TABLE_SLOTS_22(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,       \
                         member9_, member10_, member11_, member12_, member13_, member14_, member15_, member16_,        \
                         member17_, member18_, member19_, member20_, member21_, member22_)                             \
    EMBED_TABLE_SLOT(Table_, member23_, 22);

/**
 * @brief Asserts twenty-four members sit at consecutive slots from 0.
 *
 * @param[in] Table_    Struct type forwarded to EMBED_TABLE_SLOT.
 * @param[in] member1_  Member at slot 0.
 * @param[in] member2_  Member at slot 1.
 * @param[in] member3_  Member at slot 2.
 * @param[in] member4_  Member at slot 3.
 * @param[in] member5_  Member at slot 4.
 * @param[in] member6_  Member at slot 5.
 * @param[in] member7_  Member at slot 6.
 * @param[in] member8_  Member at slot 7.
 * @param[in] member9_  Member at slot 8.
 * @param[in] member10_ Member at slot 9.
 * @param[in] member11_ Member at slot 10.
 * @param[in] member12_ Member at slot 11.
 * @param[in] member13_ Member at slot 12.
 * @param[in] member14_ Member at slot 13.
 * @param[in] member15_ Member at slot 14.
 * @param[in] member16_ Member at slot 15.
 * @param[in] member17_ Member at slot 16.
 * @param[in] member18_ Member at slot 17.
 * @param[in] member19_ Member at slot 18.
 * @param[in] member20_ Member at slot 19.
 * @param[in] member21_ Member at slot 20.
 * @param[in] member22_ Member at slot 21.
 * @param[in] member23_ Member at slot 22.
 * @param[in] member24_ Member at slot 23, asserted after EMBED_TABLE_SLOTS_23 covers the first twenty-three.
 * @note EMBED_TABLE_LAYOUT selects this line for a table with twenty-four members.
 * @warning This is the longest line in the family. A table with twenty-five members has no line to
 *          expand to. EMBED_NARG also stops at twenty-four. To raise the limit, add a new line here,
 *          one more constant in EMBED_NARG, and one more parameter in EMBED_ARG_N.
 */
#define EMBED_TABLE_SLOTS_24(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,   \
                             member9_, member10_, member11_, member12_, member13_, member14_, member15_, member16_,    \
                             member17_, member18_, member19_, member20_, member21_, member22_, member23_, member24_)   \
    EMBED_TABLE_SLOTS_23(Table_, member1_, member2_, member3_, member4_, member5_, member6_, member7_, member8_,       \
                         member9_, member10_, member11_, member12_, member13_, member14_, member15_, member16_,        \
                         member17_, member18_, member19_, member20_, member21_, member22_, member23_)                  \
    EMBED_TABLE_SLOT(Table_, member24_, 23);

/**
 * @brief Asserts a table's members sit at consecutive slots and that nothing else is in it.
 *
 * @param[in] Table_ Struct type forwarded to the arity line and to sizeof.
 * @param[in] ...    Member names in slot order, one to twenty-four.
 * @note The per-member assertions catch a member left out of the list. The size assertion catches
 *       padding, since a padded struct is larger than the count times EMBED_FUNCTION_POINTER_BYTES.
 * @note EMBED_CAT builds the arity line's name from EMBED_NARG's count of the member list. The
 *       caller writes each member once.
 * @warning A member of some other type changes sizeof(Table_) and fails the size assertion.
 * @warning MSVC counts __VA_ARGS__ as the standard does only under /Zc:preprocessor. Its C11 mode turns that
 *          option on. A C++ unit under MSVC needs it on the command line, or the count is wrong and the build
 *          stops.
 */
#define EMBED_TABLE_LAYOUT(Table_, ...)                                                                                \
    EMBED_CAT(EMBED_TABLE_SLOTS_, EMBED_NARG(__VA_ARGS__))(Table_, __VA_ARGS__)                                        \
        EMBED_STATIC_ASSERT(sizeof(Table_) == (size_t)EMBED_NARG(__VA_ARGS__) * EMBED_FUNCTION_POINTER_BYTES,          \
                            #Table_ " has a member that is not in its dispatch list, or padding between two members")

/**
 * @brief Expands to static const, and to `static __device__ const` in the device pass of nvcc.
 *
 * @note Declares a dispatch table. static gives internal linkage. Each translation unit that
 *       includes the header gets its own copy. The copies do not collide at link time.
 * @note const lets the compiler resolve a call through a table entry to the function directly. That
 *       needs a table no other translation unit can reach and no code assigns to.
 * @note nvcc reads each translation unit twice, once for the host and once for the device. Each pass gets its own
 *       copy of the table. The host copy holds the host address of each function, and the device copy holds the
 *       device address. A function with EMBED_HOST_DEVICE has both, and so one initializer fills both copies. A
 *       kernel then calls through the table as a host function does.
 * @note The type of the table is the same in both passes. Only the memory that holds it changes. The copy is
 *       static, and so no other translation unit and no host code reaches the device copy.
 * @note This macro does not supply EMBED_UNUSED. Write it on the table as well. A translation unit
 *       that calls nothing through the table warns without it.
 * @warning Each member of a table with this macro must point at a function with EMBED_HOST_DEVICE. In the device
 *          pass, nvcc refuses the address of a function that has no device form.
 */
#define EMBED_TABLE_STORAGE static EMBED_PASS_MEMORY const

/**
 * @brief Expands to EMBED_ARG_N with __VA_ARGS__ followed by the constants 24 down to 0.
 *
 * @param[in] ... The list to count.
 * @return        The number of arguments, for one to twenty-four arguments.
 * @note A count of the arguments turns an arity into a number that EMBED_CAT can paste into a macro
 *       name. The preprocessor has no loop.
 * @warning An empty list gives 1. The preprocessor cannot tell an empty argument from no argument.
 * @warning Twenty-five or more arguments make EMBED_ARG_N select an argument instead of a constant.
 */
#define EMBED_NARG(...)                                                                                                \
    EMBED_NARG_(__VA_ARGS__, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0)

/**
 * @brief Expands to EMBED_ARG_N(__VA_ARGS__).
 *
 * @param[in] ... The list from EMBED_NARG, followed by the constants 24 down to 0.
 * @return        The value EMBED_ARG_N selects.
 * @note EMBED_NARG calls this macro. One more macro level expands the list of the caller before
 *       EMBED_ARG_N picks a slot from it.
 */
#define EMBED_NARG_(...) EMBED_ARG_N(__VA_ARGS__)

/**
 * @brief Expands to its twenty-fifth argument.
 *
 * @param[in] slot1_    Arguments one through twenty-four, discarded.
 * @param[in] selected_ The twenty-fifth argument.
 * @param[in] ...       Arguments beyond the twenty-fifth, discarded.
 * @return              selected_.
 * @note EMBED_NARG appends the constants 24 down to 0 after the caller's list. The caller's
 *       arguments push those constants to the right. Whichever one lands twenty-fifth is how many
 *       arguments the caller passed.
 */
#define EMBED_ARG_N(slot1_, slot2_, slot3_, slot4_, slot5_, slot6_, slot7_, slot8_, slot9_, slot10_, slot11_, slot12_, \
                    slot13_, slot14_, slot15_, slot16_, slot17_, slot18_, slot19_, slot20_, slot21_, slot22_, slot23_, \
                    slot24_, selected_, ...)                                                                           \
    selected_

/**
 * @brief Applies macro_ to one argument, one line for each count of arguments up to twenty-four.
 *
 * @param[in] macro_          The function-like macro that takes one argument.
 * @param[in] first_argument_ The first argument. Each line applies macro_ to it, and passes the rest to the line one
 *                            count below.
 * @param[in] ...             The rest of the arguments.
 * @note EMBED_FOR_EACH selects the line through EMBED_NARG, and so the family stops at twenty-four, as EMBED_NARG
 *       does.
 */
#define EMBED_FOR_EACH_1(macro_, first_argument_) macro_(first_argument_)
#define EMBED_FOR_EACH_2(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_1(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_3(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_2(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_4(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_3(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_5(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_4(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_6(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_5(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_7(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_6(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_8(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_7(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_9(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_8(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_10(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_9(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_11(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_10(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_12(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_11(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_13(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_12(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_14(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_13(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_15(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_14(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_16(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_15(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_17(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_16(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_18(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_17(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_19(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_18(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_20(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_19(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_21(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_20(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_22(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_21(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_23(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_22(macro_, __VA_ARGS__)
#define EMBED_FOR_EACH_24(macro_, first_argument_, ...) macro_(first_argument_), EMBED_FOR_EACH_23(macro_, __VA_ARGS__)

/**
 * @brief Expands to macro_ applied to each argument, with a comma between two of them.
 *
 * @param[in] macro_ The function-like macro that takes one argument.
 * @param[in] ...    One to twenty-four arguments.
 * @note The list goes into a braced initializer or an argument list as it is. Each argument appears once, and so an
 *       argument with a side effect has the effect one time, where macro_ evaluates it one time.
 * @warning MSVC counts __VA_ARGS__ as the standard does only under /Zc:preprocessor, as EMBED_TABLE_LAYOUT notes.
 */
#define EMBED_FOR_EACH(macro_, ...) EMBED_CAT(EMBED_FOR_EACH_, EMBED_NARG(__VA_ARGS__))(macro_, __VA_ARGS__)

/**
 * @brief Expands to entry_(&(ArgsType_){__VA_ARGS__}).
 *
 * @param[in] entry_    Function called with the address of the literal.
 * @param[in] ArgsType_ Type of the compound literal.
 * @param[in] ...       Initializers for the compound literal.
 * @return              The value entry_ returns.
 * @note One pointer costs one register at any arity. A long parameter list fills the registers and
 *       spills the rest onto the stack.
 * @note C sets to zero each member that the initializer does not name. A compound literal in an
 *       argument lives to the end of the block around it. So entry_ can retain the pointer for the full
 *       call.
 * @note A call must give each member of each Cfg in these headers. No pointer member takes zero, and a call that
 *       leaves one out reads through a null pointer.
 * @note No revision of C++ has compound literals. In C++ the macro builds a braced temporary of ArgsType_ and
 *       passes its address through embed_cfg_address. The temporary lives to the end of the full-expression, which
 *       covers the call and no more.
 * @note A call in C++ before C++20 gives the initializers in the order of the members, with no designators.
 *       Each call in these headers does so, and so each header compiles as C++11.
 * @note EMBED_ENTRY and EMBED_ENTRY_V expand this macro at a definition site, which is a .c file. That file
 *       compiles as C, or as CUDA under nvcc. A C++ translation unit that is not CUDA sees the prototype under
 *       EMBED_BEGIN_DECLS and never the expansion.
 * @warning entry_ receives the address of the literal [BORROWS]. In C++ the address is good for the call
 *          alone, so entry_ must not retain it.
 */
#if defined(__cplusplus)
#define EMBED_CALL(entry_, ArgsType_, ...) entry_(embed_cfg_address(ArgsType_{__VA_ARGS__}))

/**
 * @brief The address of a Cfg, for EMBED_CALL in C++, where a braced temporary has no address operator.
 *
 * @param[in] cfg The Cfg [BORROWS].
 * @return        The address of cfg, good to the end of the full-expression of the call.
 * @note Cfg_ is the type of the Cfg. The template has C++ linkage, inside the C guard of this header.
 * @note The address is not const, as the address of a compound literal of C is not. A backend that takes a
 *       pointer to a Ctx that it can write to then takes the same call in C and in C++.
 * @note EMBED_CALL gives a braced temporary, which binds to the reference of a temporary. An object with a name
 *       does not bind, and so this template takes no address of an object that outlives the call.
 */
extern "C++" template <typename Cfg_> EMBED_HOST_DEVICE inline Cfg_ *embed_cfg_address(Cfg_ &&cfg)
{
    return &cfg;
}
#else
#define EMBED_CALL(entry_, ArgsType_, ...) entry_(&(ArgsType_){__VA_ARGS__})
#endif

/**
 * @brief Defines an entry point that returns a value and forwards an argument pack.
 *
 * @param[in] entry_prefix_   Prefix of the emitted entry point, pasted ahead of name_.
 * @param[in] backend_prefix_ Prefix of the backend the entry calls, pasted ahead of name_.
 * @param[in] CtxType_        Type of the compound literal the backend receives.
 * @param[in] CfgType_        Type the emitted entry takes a pointer to.
 * @param[in] ReturnType_     Return type of the emitted function.
 * @param[in] name_           Core name, pasted onto both prefixes.
 * @param[in] ...             Initializers for the CtxType_ literal, written from members of args.
 * @return                    What the backend returns.
 * @note One shape for each entry in the library. A caller writes the same call at each module.
 *       The entry tests nothing. The backend that it names does each check that an operation needs.
 * @note The entry has EMBED_HOST_DEVICE. Under nvcc it compiles into the host pass and the device pass, and its
 *       prototype and its backend must have the same mark.
 * @warning The initializers dereference args, so it must not be NULL [BORROWS].
 */
#define EMBED_ENTRY(entry_prefix_, backend_prefix_, CtxType_, CfgType_, ReturnType_, name_, ...)                       \
    EMBED_HOST_DEVICE ReturnType_ entry_prefix_##name_(const CfgType_ *args)                                           \
    {                                                                                                                  \
        return EMBED_CALL(backend_prefix_##name_, CtxType_, __VA_ARGS__);                                              \
    }

/**
 * @brief Defines a void entry point that forwards an argument pack.
 *
 * @param[in] entry_prefix_   Prefix of the emitted entry point, pasted ahead of name_.
 * @param[in] backend_prefix_ Prefix of the backend the entry calls, pasted ahead of name_.
 * @param[in] CtxType_        Type of the compound literal the backend receives.
 * @param[in] CfgType_        Type the emitted entry takes a pointer to.
 * @param[in] name_           Core name, pasted onto both prefixes.
 * @param[in] ...             Initializers for the CtxType_ literal, written from members of args.
 * @note The same body as EMBED_ENTRY, without the return. Two macros exist because void does not
 *       work as ReturnType_. With `void` there, the macro still emits `return backend(...)`, and C
 *       forbids a return with an expression in a function that returns void.
 * @note The entry has EMBED_HOST_DEVICE, as EMBED_ENTRY gives.
 * @warning The initializers dereference args, so it must not be NULL [BORROWS].
 */
#define EMBED_ENTRY_V(entry_prefix_, backend_prefix_, CtxType_, CfgType_, name_, ...)                                  \
    EMBED_HOST_DEVICE void entry_prefix_##name_(const CfgType_ *args)                                                  \
    {                                                                                                                  \
        EMBED_CALL(backend_prefix_##name_, CtxType_, __VA_ARGS__);                                                     \
    }

EMBED_END_DECLS

#endif
