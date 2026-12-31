# The LittleFS filesystem

ProtoCore reads and writes a flash partition in the LittleFS format, version 2. The code is C11 on MMgr. It uses no library and no standard library, and it runs on each board that gives it three flash calls.

A partition that another LittleFS writer made mounts with its files. A partition that ProtoCore made mounts in each LittleFS reader of version 2.1.

## Files

| File                    | What it does                                              |
| ----------------------- | --------------------------------------------------------- |
| `little_fs_tag.h`       | The tags and the numbers of the format                    |
| `little_fs_pair.[ch]`   | Reads one metadata pair: its log, its names, its state    |
| `little_fs_list.[ch]`   | Reads the block list of a large file                      |
| `little_fs_tree.[ch]`   | Mounts, follows a path, lists a directory                 |
| `little_fs_commit.[ch]` | Writes one metadata pair                                  |
| `little_fs_store.[ch]`  | Finds free blocks, changes files and directories, repairs |
| `little_fs_file.[ch]`   | An open file: read, write, sync                           |

All of them are in `src/server/storage/little_fs/`. `PROTOCORE_ENABLE_LITTLE_FS` turns them on.

## The flash

The caller gives a `LittleFsDevice`: `read`, `program` and `erase`, the bytes of a block, the count of the blocks, and the smallest program. Each call gives `EMBED_FALSE` where the flash does not do it.

The smallest program must divide `PROTOCORE_LITTLE_FS_BUFFER`, which is 256. Another flash does not open a file for a write.

The erased value of the flash can be `0xFF`, `0x00`, or the old data. Each program has a read behind it. A block that does not take its data goes out of use for that data, and another block takes it.

## The format

**A metadata pair** is two blocks with one log. The log has the names, the sizes and the places of the files. Each commit ends with a CRC. The block with the newer revision counts, if it has a good commit.

**A directory** is one or more pairs. All pairs of the filesystem are one chain that starts at the blocks 0 and 1. The names in a directory are in order. The first octet that differs decides. A name comes behind each longer name that starts with it: `f10` is in front of `f1`.

**A small file** has its bytes in the log of its directory. ProtoCore does this up to one eighth of a block, and up to `PROTOCORE_LITTLE_FS_BUFFER`. It reads small files of each length.

**A large file** is a list of blocks. The directory names the last one. The block _n_ starts with one pointer for each power of two that divides _n_, and the pointer _x_ goes to the block _n_ - 2^_x_.

**The global state** is the XOR of one part in each pair. It has the move of a rename that is not complete, and a mark for a repair.

## A loss of power

Each change is whole, or it did not occur.

- A change of one pair is one commit. It goes behind the last commit, or the state after the change goes into the other block of the pair. The old log stays until the new one has its CRC.
- A rename from one pair to another has a first commit and a second commit. The first one gives the file its new name, and it puts the move into the global state. From then on, the old name does not count. The second commit takes the old name away.
- A new or a removed directory, and a pair that moves to another block, set the mark for a repair until each address is correct.
- New data of a file goes into free blocks. The directory names them at a sync. Thus a loss of power leaves the file as the last sync left it.

A mount writes nothing. The first change after a mount does the repair.

While a repair is open, the chain can have the old address of a pair. The search for free blocks then looks into each directory by its name too.

## Memory

With blocks of 4096 bytes and four open files, the filesystem takes about 8.6 KB of RAM. A call that changes a file takes a
second block from the pool of its worker, and it gives the block back before its return. No part of it is on a heap.

| Part                                               | Octets    | Set with                                                                           |
| -------------------------------------------------- | --------- | ---------------------------------------------------------------------------------- |
| One block, and room for one change                 | 5460      | `PROTOCORE_LITTLE_FS_BLOCK`                                                        |
| Each open file: its buffer, its path and its state | about 590 | `PROTOCORE_LITTLE_FS_BUFFER`, `PROTOCORE_LITTLE_FS_PATH`, `PROTOCORE_MNT_MAX_OPEN` |
| The map of the free blocks, and the state          | about 700 |                                                                                    |

The map has 1024 bits. A larger flash uses it more than one time. A larger buffer makes writes faster, and longer files go
into their directory.

## Limits

- The names have 255 bytes at most, and the files 2147483647.
- A path has `PROTOCORE_LITTLE_FS_PATH` bytes at most, 256 with its NUL.
- One handle can write a file at a time. A reader has the version of its open to the end.
- A pair of blocks moves after rewrite 513. The blocks 0 and 1 cannot move. When they have that count, the root directory goes to a pair of its own.
- A directory cannot go into itself. The call gives `EMBED_FALSE`.
- A flash with a bad block 0 or 1 takes no changes.

## How it is tested

The checks compare each result with the LittleFS library, version 2.11.3. The library is a test oracle alone, and no part of it is in ProtoCore.

| Check      | What it does                                                                                    |
| ---------- | ----------------------------------------------------------------------------------------------- |
| Pair       | Reads each pair of random images, and compares each tag and each name                           |
| Tree       | Reads each file, directory and list, in whole and in random parts                               |
| Commit     | Writes random commits with cuts and silent bit errors                                           |
| Store      | Random changes. After each one, the oracle mounts the flash and compares all files              |
| Aimed cuts | Takes a change that has several steps, and cuts the power at each one                           |
| Full flash | Fills a flash of each size from 4 to 59 blocks to the last block, and then takes each file away |
| File       | Four open files, writes at each place, gaps, syncs and cuts                                     |
| Board      | An ESP32-S3 changes files, and the PC resets it at random times                                 |

CI has no copy of the library. It has a first suite and a second suite of its own. `native_little_fs` has the calls of an application, and a partition that the library made. `native_little_fs_wear` has a small flash with a short life. It cuts the power at each step of a change, and one more time in the repair. It also makes single reads fail, and it puts wrong data with a good CRC on the flash.

The simulated flash turns bits one way alone, and an erase alone turns them back. A cut leaves a part of a program with some bits not turned.

Each check except the full flash and the board has a list of faults that a person puts into the code. The check of the store does not find two of them yet. One is wear that does not spread. The other is a parent directory that moves to another block while it gets a new directory.

A reset of a board does not take the power from the flash. The flash then ends an erase that runs. The simulation has the cuts in the middle of a program.
