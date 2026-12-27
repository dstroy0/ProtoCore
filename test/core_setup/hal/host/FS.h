#pragma once
// Mock filesystem for native unit tests.
// Mimics the subset of the ESP32 Arduino fs::FS / fs::File API used by
// PC::serve_file().

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "numeros_scribo/numeros_scribo.h"

namespace fs
{

// Test hook: FS::open() of exactly this path returns an invalid File even when the node
// exists - models a resource that exists()/stat reports but that cannot be opened (a
// concurrent delete, permission, or FS error), exercising the TOCTOU re-open guards.
// Empty (default) disables it. Declared early so the tree/reset helpers can clear it.
inline const char *&_mock_open_fail_path()
{
    static const char *p = "";
    return p;
}

// ---------------------------------------------------------------------------
// Opt-in in-memory directory tree (for WebDAV / recursive-FS handler tests)
//
// Disabled by default: with the tree off, every function below behaves exactly
// as the original files-only mock. Thus existing tests are completely unaffected.
// A test that needs directories (mkdir / openNextFile / isDirectory / rename /
// rmdir) calls mock_fs_tree_enable() in setUp(); open("w"/"a") then persists per
// path so a recursive copy can read written files back.
// ---------------------------------------------------------------------------

struct MockNode
{
    char path[160];
    embed_bool used;
    embed_bool is_dir;
    embed_word len;
    embed_u8 data[2048];
};

inline MockNode *_tree_nodes()
{
    static MockNode n[64];
    return n;
}
inline embed_bool &_tree_on()
{
    static embed_bool on = EMBED_FALSE;
    return on;
}
inline MockNode *_tree_find(const char *path)
{
    MockNode *n = _tree_nodes();
    for (int i = 0; i < 64; i++)
    {
        if (n[i].used && (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (n[i].path), .cap = MMGR_CARCER_MAX,
                                      .other = (path), .ci = EMBED_FALSE)) == 0)
        {
            return &n[i];
        }
    }
    return EMBED_NULL;
}
inline MockNode *_tree_add(const char *path, embed_bool is_dir)
{
    MockNode *e = _tree_find(path);
    if (e)
    {
        return e;
    }
    MockNode *n = _tree_nodes();
    for (int i = 0; i < 64; i++)
    {
        if (!n[i].used)
        {
            n[i].used = EMBED_TRUE;
            n[i].is_dir = is_dir;
            n[i].len = 0;
            ([&]() -> int {
                static const mmgr_field spec[] = {MMGR_STR, MMGR_END};
                const mmgr_fval values[] = {MMGR_VSTR((const char *)(path))};
                return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(n[i].path),
                                       .cap = (embed_word)(EMBED_SIZEOF(n[i].path)), .spec = spec, .vals = values,
                                       .nvals = 1u);
            }());
            return &n[i];
        }
    }
    return EMBED_NULL;
}
// True when `path` is a direct child of directory `dir` (exactly one level deeper).
inline embed_bool _tree_is_child(const char *dir, const char *path)
{
    embed_word dl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (dir), .cap = MMGR_CARCER_MAX);
    if ((EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (path), .cap = (dl), .other = (dir), .ci = EMBED_FALSE) <
         (embed_word)(dl)) != 0 ||
        path[dl] != '/')
    {
        return EMBED_FALSE;
    }
    return ((char *)(embed_address)EMBED_CALL(
               cellul.chr, CatenaFinitaCfg, .src = (path + dl + 1), .cap = MMGR_CARCER_MAX,
               .byte = (embed_u8)('/'))) == EMBED_NULL; // no further separator -> direct child
}
inline void mock_fs_tree_enable()
{
    _tree_on() = EMBED_TRUE;
    _mock_open_fail_path() = ""; // clear a forced open-failure a prior test may have set
    MockNode *n = _tree_nodes();
    for (int i = 0; i < 64; i++)
    {
        n[i].used = EMBED_FALSE;
    }
}
inline void mock_fs_tree_disable()
{
    _tree_on() = EMBED_FALSE;
}

// ---------------------------------------------------------------------------
// Shared mock state -- use mock_fs_set() / mock_fs_clear() in tests
// ---------------------------------------------------------------------------

inline const embed_u8 *&_mock_data()
{
    static const embed_u8 *p = EMBED_NULL;
    return p;
}
inline embed_word &_mock_size()
{
    static embed_word s = 0;
    return s;
}
inline embed_bool &_mock_valid()
{
    static embed_bool v = EMBED_FALSE;
    return v;
}

inline void mock_fs_set(const embed_u8 *data, embed_word size)
{
    _mock_data() = data;
    _mock_size() = size;
    _mock_valid() = EMBED_TRUE;
}

inline void mock_fs_set(const char *text)
{
    _mock_data() = (const embed_u8 *)(text);
    _mock_size() = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = MMGR_CARCER_MAX);
    _mock_valid() = EMBED_TRUE;
}

inline void mock_fs_clear()
{
    _mock_data() = EMBED_NULL;
    _mock_size() = 0;
    _mock_valid() = EMBED_FALSE;
}

// Test hook: cap the total bytes File::read() will yield, regardless of file size -
// models a truncated file / mid-body I/O error so the read returns 0 while bytes
// remain. PROTOCORE_WORD_MAX (default) reads normally.
inline embed_word &_mock_read_limit()
{
    static embed_word v = (embed_word)-1;
    return v;
}

// ---------------------------------------------------------------------------
// Write capture (for streaming-upload tests): File::write() appends here when a
// file is opened in "w"/"a" mode.
// ---------------------------------------------------------------------------

inline embed_u8 *_mock_wbuf()
{
    static embed_u8 b[8192];
    return b;
}
inline embed_word &_mock_wlen()
{
    static embed_word n = 0;
    return n;
}
inline void mock_fs_write_reset()
{
    _mock_wlen() = 0;
}
inline embed_word mock_fs_written()
{
    return _mock_wlen();
}
inline const embed_u8 *mock_fs_wdata()
{
    return _mock_wbuf();
}

// ---------------------------------------------------------------------------
// File
// ---------------------------------------------------------------------------

class File
{
    const embed_u8 *_data;
    embed_word _size;
    embed_word _pos;
    embed_bool _open;
    long _mtime;
    // Tree-mode extensions (all null/false in legacy mode).
    MockNode *_wnode;   ///< write target node (tree open "w"/"a")
    embed_bool _is_dir; ///< this File is a directory
    char _dir[160];     ///< directory path, for openNextFile iteration
    int _cursor;        ///< next node index to scan for openNextFile

  public:
    File()
        : _data(EMBED_NULL), _size(0), _pos(0), _open(EMBED_FALSE), _mtime(0), _wnode(EMBED_NULL), _is_dir(EMBED_FALSE),
          _cursor(0)
    {
        _dir[0] = '\0';
    }
    File(const embed_u8 *data, embed_word size, long mtime = 0)
        : _data(data), _size(size), _pos(0), _open(EMBED_TRUE), _mtime(mtime), _wnode(EMBED_NULL), _is_dir(EMBED_FALSE),
          _cursor(0)
    {
        _dir[0] = '\0';
    }
    // Writable sink: bytes go to the shared write-capture buffer.
    explicit File(embed_bool open_writable)
        : _data(EMBED_NULL), _size(0), _pos(0), _open(open_writable), _mtime(0), _wnode(EMBED_NULL),
          _is_dir(EMBED_FALSE), _cursor(0)
    {
        _dir[0] = '\0';
    }
    // Tree-backed file: read from / write to an in-memory node.
    File(MockNode *node, embed_bool writing)
        : _data(node ? node->data : EMBED_NULL), _size(node ? node->len : 0), _pos(0), _open(node != EMBED_NULL),
          _mtime(0), _wnode(writing ? node : EMBED_NULL), _is_dir(node ? node->is_dir : EMBED_FALSE), _cursor(0)
    {
        ([&]() -> int {
            static const mmgr_field spec[] = {MMGR_STR, MMGR_END};
            const mmgr_fval values[] = {MMGR_VSTR((const char *)(node ? node->path : ""))};
            return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(_dir),
                                   .cap = (embed_word)(EMBED_SIZEOF(_dir)), .spec = spec, .vals = values, .nvals = 1u);
        }());
    }

    embed_word write(const embed_u8 *src, embed_word sz)
    {
        if (!_open)
        {
            return 0;
        }
        if (_wnode) // tree mode: append into the node (bounded by its buffer)
        {
            embed_word cap = EMBED_SIZEOF(_wnode->data) - _wnode->len;
            embed_word w = sz < cap ? sz : cap;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (_wnode->data + _wnode->len), .src = (src), .bytes = (w));
            _wnode->len += w;
            return w;
        }
        embed_word cap = 8192 - _mock_wlen();
        embed_word w = sz < cap ? sz : cap;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (_mock_wbuf() + _mock_wlen()), .src = (src), .bytes = (w));
        _mock_wlen() += w;
        return w;
    }
    embed_word write(embed_u8 b)
    {
        return write(&b, 1);
    }

    embed_word read(embed_u8 *dst, embed_word sz)
    {
        if (!_open || _pos >= _size)
        {
            return 0;
        }
        embed_word cap = _mock_read_limit();
        if (_pos >= cap)
        {
            return 0; // truncated/short-reading file: 0 with bytes still remaining
        }
        embed_word avail = _size - _pos;
        embed_word n = (sz < avail) ? sz : avail;
        if (_pos + n > cap)
        {
            n = cap - _pos; // clamp this read to the truncation point
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (dst), .src = (_data + _pos), .bytes = (n));
        _pos += n;
        return n;
    }

    embed_bool isDirectory() const
    {
        return _is_dir;
    }
    const char *name() const
    {
        return _dir; // full path; the server applies dav_basename() to it
    }
    // Iterate direct children of this directory (tree mode). Returns an invalid
    // File when exhausted, matching fs::File::openNextFile().
    File openNextFile(const char * = "r")
    {
        if (!_is_dir)
        {
            return File();
        }
        MockNode *nodes = _tree_nodes();
        for (; _cursor < 64; _cursor++)
        {
            MockNode *c = &nodes[_cursor];
            if (c->used && _tree_is_child(_dir, c->path))
            {
                _cursor++;
                return File(c, EMBED_FALSE);
            }
        }
        return File();
    }

    // Mirrors fs::File::seek(pos, SeekSet) for Range request tests.
    embed_bool seek(embed_u32 pos)
    {
        if (!_open || pos > _size)
        {
            return EMBED_FALSE;
        }
        _pos = pos;
        return EMBED_TRUE;
    }

    embed_word size() const
    {
        return _size;
    }
    long getLastWrite() const
    {
        return _mtime;
    }
    void close()
    {
        _open = EMBED_FALSE;
    }
    explicit operator embed_bool() const
    {
        return _open;
    }
};

// ---------------------------------------------------------------------------
// Path-aware registry (for serve_static / gzip tests)
//
// Legacy single-file API (mock_fs_set / open path-agnostic) is preserved for
// existing tests. When at least one mock_fs_add(path,...) entry is registered,
// open()/exists() become path-aware and the legacy single file is ignored.
// ---------------------------------------------------------------------------

struct MockFsEntry
{
    const char *path;
    const embed_u8 *data;
    embed_word size;
    long mtime;
};

inline MockFsEntry *_mock_entries()
{
    static MockFsEntry e[16];
    return e;
}
inline int &_mock_entry_count()
{
    static int n = 0;
    return n;
}

inline void mock_fs_add(const char *path, const embed_u8 *data, embed_word size, long mtime = 0)
{
    int &n = _mock_entry_count();
    if (n < 16)
    {
        _mock_entries()[n].path = path;
        _mock_entries()[n].data = data;
        _mock_entries()[n].size = size;
        _mock_entries()[n].mtime = mtime;
        n++;
    }
}
inline void mock_fs_add(const char *path, const char *text, long mtime = 0)
{
    mock_fs_add(path, (const embed_u8 *)(text),
                EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = MMGR_CARCER_MAX), mtime);
}
inline void mock_fs_reset()
{
    _mock_entry_count() = 0;
    mock_fs_clear();
    _mock_read_limit() = (embed_word)-1; // clear a short-read cap a prior test may have set
    _mock_open_fail_path() = "";         // clear a forced open-failure a prior test may have set
}
inline const MockFsEntry *_mock_find(const char *path)
{
    for (int i = 0; i < _mock_entry_count(); i++)
    {
        if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (_mock_entries()[i].path), .cap = MMGR_CARCER_MAX,
                         .other = (path), .ci = EMBED_FALSE)) == 0)
        {
            return &_mock_entries()[i];
        }
    }
    return EMBED_NULL;
}

// ---------------------------------------------------------------------------
// FS
// ---------------------------------------------------------------------------

class FS
{
  public:
    File open(const char *path, const char *mode = "r")
    {
        if (_mock_open_fail_path()[0] && (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .cap = MMGR_CARCER_MAX,
                                                      .other = (_mock_open_fail_path()), .ci = EMBED_FALSE)) == 0)
        {
            return File(); // test hook: exists() but open() fails (TOCTOU / FS error)
        }
        if (_tree_on())
        {
            embed_bool writing = mode && (mode[0] == 'w' || mode[0] == 'a');
            if (writing)
            {
                MockNode *n = _tree_find(path);
                if (!n)
                {
                    n = _tree_add(path, EMBED_FALSE);
                }
                if (n && mode[0] == 'w')
                {
                    n->len = 0; // truncate
                }
                return File(n, EMBED_TRUE);
            }
            MockNode *n = _tree_find(path);
            return n ? File(n, EMBED_FALSE) : File();
        }
        // Write/append mode -> a writable sink (captured via mock_fs_written()).
        if (mode && (mode[0] == 'w' || mode[0] == 'a'))
        {
            return File(EMBED_TRUE);
        }
        if (_mock_entry_count() > 0)
        {
            const MockFsEntry *e = _mock_find(path);
            return e ? File(e->data, e->size, e->mtime) : File();
        }
        // Legacy path-agnostic single-file behavior.
        if (_mock_valid() && _mock_data())
        {
            return File(_mock_data(), _mock_size());
        }
        return File(); // invalid - signals file-not-found
    }

    embed_bool exists(const char *path)
    {
        if (_tree_on())
        {
            return _tree_find(path) != EMBED_NULL;
        }
        if (_mock_entry_count() > 0)
        {
            return _mock_find(path) != EMBED_NULL;
        }
        return _mock_valid(); // legacy: any path "exists" if a file is set
    }

    // Directory operations - only meaningful in tree mode; no-ops/false otherwise.
    embed_bool mkdir(const char *path)
    {
        if (!_tree_on())
        {
            return EMBED_TRUE; // legacy callers don't model dirs
        }
        if (_tree_find(path))
        {
            return EMBED_FALSE; // already exists
        }
        return _tree_add(path, EMBED_TRUE) != EMBED_NULL;
    }
    embed_bool rmdir(const char *path)
    {
        return remove(path);
    }
    embed_bool remove(const char *path)
    {
        if (!_tree_on())
        {
            return EMBED_TRUE;
        }
        MockNode *n = _tree_find(path);
        if (!n)
        {
            return EMBED_FALSE;
        }
        n->used = EMBED_FALSE;
        return EMBED_TRUE;
    }
    embed_bool rename(const char *from, const char *to)
    {
        if (!_tree_on())
        {
            return EMBED_TRUE;
        }
        MockNode *n = _tree_find(from);
        if (!n)
        {
            return EMBED_FALSE;
        }
        // Re-path the node and (for a directory) every descendant under it.
        embed_word fl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (from), .cap = MMGR_CARCER_MAX);
        MockNode *nodes = _tree_nodes();
        for (int i = 0; i < 64; i++)
        {
            MockNode *c = &nodes[i];
            if (!c->used)
            {
                continue;
            }
            if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (c->path), .cap = MMGR_CARCER_MAX, .other = (from),
                             .ci = EMBED_FALSE)) == 0 ||
                ((EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (c->path), .cap = (fl), .other = (from),
                             .ci = EMBED_FALSE) < (embed_word)(fl)) == 0 &&
                 c->path[fl] == '/'))
            {
                char np[160];
                ([&]() -> int {
                    static const mmgr_field spec[] = {MMGR_STR, MMGR_STR, MMGR_END};
                    const mmgr_fval values[] = {MMGR_VSTR((const char *)(to)), MMGR_VSTR((const char *)(c->path + fl))};
                    return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(np),
                                           .cap = (embed_word)(EMBED_SIZEOF(np)), .spec = spec, .vals = values,
                                           .nvals = 2u);
                }());
                ([&]() -> int {
                    static const mmgr_field spec[] = {MMGR_STR, MMGR_END};
                    const mmgr_fval values[] = {MMGR_VSTR((const char *)(np))};
                    return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(c->path),
                                           .cap = (embed_word)(EMBED_SIZEOF(c->path)), .spec = spec, .vals = values,
                                           .nvals = 1u);
                }());
            }
        }
        return EMBED_TRUE;
    }
};

} // namespace fs
