# Security Audit: Box3D Deserialization and File Loading

**Scope:** Compound shape deserialization, dynamic tree loading, height field loading, and supporting I/O utilities.

**Date:** 2026-08-15

---

## Finding 1: Insufficient Validation in `b3ConvertBytesToCompound` — Out-of-Bounds Memory Access

**File:** `/workspace/src/compound.c`  
**Lines:** 641–667  
**Severity:** CRITICAL

### Vulnerable Code

```c
b3CompoundData* b3ConvertBytesToCompound( uint8_t* bytes, int byteCount )
{
    b3CompoundData* compound = (b3CompoundData*)bytes;
    if ( compound->version != B3_COMPOUND_VERSION )
    {
        return NULL;
    }

    if ( compound->byteCount < (int)sizeof( b3CompoundData ) )
    {
        return NULL;
    }

    if ( byteCount != compound->byteCount )
    {
        return NULL;
    }

    if ( compound->nodeOffset <= 0 )
    {
        return NULL;
    }

    // this mutates the input bytes
    compound->tree.nodes = (b3TreeNode*)( (intptr_t)compound + compound->nodeOffset );
    return compound;
}
```

### Issue

After deserialization, the compound is used via accessor functions like `b3GetCompoundHull`, `b3GetCompoundCapsule`, `b3GetCompoundMesh`, and `b3GetCompoundSphere`. These functions use attacker-controlled offsets (`hullOffset`, `meshOffset`, `capsuleOffset`, `sphereOffset`, `materialOffset`) directly to compute pointers:

```c
const b3HullInstance* hullInstances = (const b3HullInstance*)( (intptr_t)compound + compound->hullOffset );
```

**Missing validations in `b3ConvertBytesToCompound`:**
1. `nodeOffset` is not checked to be within `[sizeof(b3CompoundData), byteCount)`.
2. `capsuleOffset`, `hullOffset`, `meshOffset`, `sphereOffset`, `materialOffset` are never validated against `byteCount`.
3. `capsuleCount`, `hullCount`, `meshCount`, `sphereCount` are never validated — an attacker can set these to arbitrary values.
4. No check that `offset + count * sizeof(Element)` fits within the buffer.

### Attack Path

An attacker crafts a malicious `.b3c` compound file with:
- Valid `version` and `byteCount` fields
- An `hullOffset` pointing past the end of the buffer or to a negative value that wraps
- A large `hullCount` that causes subsequent array indexing to read/write out of bounds

When the game/application loads this file and calls `b3GetCompoundHull(compound, i)`, it reads memory at an arbitrary offset relative to the buffer base, leading to information disclosure or code execution if combined with heap spraying.

### Recommendation

Add comprehensive bounds checks in `b3ConvertBytesToCompound`:
- Validate that every offset + count * element_size fits within `byteCount`.
- Validate that `nodeOffset + tree.nodeCapacity * sizeof(b3TreeNode) <= byteCount`.
- Validate all counts are non-negative and reasonable (e.g., < `B3_MAX_CHILD_SHAPES`).

---

## Finding 2: Integer Overflow in `b3DynamicTree_Load` — Heap Overflow via Crafted `nodeCapacity`

**File:** `/workspace/src/dynamic_tree.c`  
**Lines:** 2131–2189  
**Severity:** HIGH

### Vulnerable Code

```c
b3DynamicTree b3DynamicTree_Load( const char* fileName, float scale )
{
    b3DynamicTree tree = { 0 };
    // ... fread(&tree, sizeof(b3DynamicTree), 1, file) ...

    if ( tree.nodeCapacity > 0 )
    {
        tree.nodes = (b3TreeNode*)b3Alloc( tree.nodeCapacity * sizeof( b3TreeNode ) );
        readCount = (int)fread( tree.nodes, sizeof( b3TreeNode ), tree.nodeCapacity, file );
        // ...
    }
    // ...
}
```

### Issue

1. **No upper-bound check on `tree.nodeCapacity`:** The value is read directly from the untrusted file. On a 32-bit system, `tree.nodeCapacity * sizeof(b3TreeNode)` can overflow, causing `b3Alloc` to allocate a much smaller buffer while `fread` reads `nodeCapacity` elements into it.

2. **`b3Alloc` does not return NULL on failure in all paths:** The default implementation calls `aligned_alloc` or `_aligned_malloc` which may return NULL, but the code only asserts `ptr != NULL` (compiled out in release builds). If allocation fails silently, subsequent `fread` writes to a NULL or undersized buffer.

3. **No validation of `tree.nodeCount`, `tree.proxyCount`, `tree.root`, or `tree.freeList`:** After loading, these indices are used to access `tree.nodes[index]` without bounds checking. An attacker can set `tree.root = 0x7FFFFFFF` to cause out-of-bounds access on the next tree operation.

### Attack Path

- Craft a tree file where `nodeCapacity = 0x40000001` on a platform where `sizeof(b3TreeNode)` is 64 bytes.
- `0x40000001 * 64 = 0x1000000040` which truncates to `0x40` (64 bytes) on 32-bit `size_t`.
- `b3Alloc(64)` succeeds, `fread` writes `0x40000001 * 64` bytes = massive heap overflow.

### Recommendation

- Add a maximum bound on `nodeCapacity` (e.g., 16M nodes).
- On 64-bit platforms, check for overflow: `if ((size_t)tree.nodeCapacity > SIZE_MAX / sizeof(b3TreeNode))`.
- Validate `tree.root`, `tree.freeList`, and `tree.nodeCount` are in `[0, nodeCapacity)` or `B3_NULL_INDEX`.

---

## Finding 3: Integer Overflow in `b3LoadHeightField` — Unbounded `countX * countZ` Allocation

**File:** `/workspace/src/height_field.c`  
**Lines:** 1492–1583  
**Severity:** HIGH

### Vulnerable Code

```c
b3HeightFieldData* b3LoadHeightField( const char* fileName )
{
    // ...
    // Read dimensions
    if ( B3_FILE_SCAN( file, "%d %d", &data.countX, &data.countZ ) != 2 )
    { /* ... */ }

    // Allocate and read height data
    int heightCount = data.countX * data.countZ;
    data.heights = (float*)b3Alloc( heightCount * sizeof( float ) );
    // ...
}
```

### Issue

1. **No validation of `countX` and `countZ`:** An attacker can provide negative values or extremely large values in the text file.

2. **Integer overflow:** `data.countX * data.countZ` uses `int` multiplication. If `countX = 65536` and `countZ = 65536`, the result is `4294967296` which overflows a 32-bit int to `0`, causing `b3Alloc(0)` to return NULL. Then `data.heights[i]` in the loop dereferences NULL.

3. **No minimum check:** The code does not verify `countX >= 2 && countZ >= 2` (the minimum for a valid height field). With `countX = 0`, `heightCount = 0` and downstream `(countX - 1) * (countZ - 1)` produces `-1`, passed to `b3Alloc` as a `size_t` (huge allocation or wrap-around).

4. **The `materialCount` calculation** `(data.countX - 1) * (data.countZ - 1)` can also overflow or go negative.

### Attack Path

Supply a height field text file with:
```
2147483647 2
```
Then `heightCount = 2147483647 * 2 = -2` (signed overflow) → `b3Alloc(-2)` is called with a massive `size_t` value → either OOM crash or with certain allocators a small allocation → heap overflow in the read loop.

### Recommendation

- Validate `countX >= 2 && countZ >= 2` and add upper bounds.
- Use checked multiplication: `if (countX > INT_MAX / countZ) return NULL;`
- Validate `heightCount * sizeof(float)` does not overflow `size_t`.

---

## Finding 4: Stack Buffer Overflow in `b3ReadBinaryFile` — Path Concatenation

**File:** `/workspace/src/core.c`  
**Lines:** 316–366  
**Severity:** MEDIUM

### Vulnerable Code

```c
void* b3ReadBinaryFile( const char* prefix, const char* fileName, int* memSize )
{
    // ...
    char buffer[128];
    snprintf( buffer, sizeof( buffer ), "%s%s", prefix, fileName );
    // ...
}
```

### Issue

While `snprintf` is truncation-safe (no overflow), the concatenation silently truncates the path. If `prefix + fileName` exceeds 127 characters, the file opened is not the file the caller intended. This is a path truncation issue rather than a buffer overflow, but in security-sensitive contexts it could be exploited for:
- Opening a different file than intended (confused deputy).
- Bypassing path-based security checks that operate on the unconcatenated strings.

The real risk here is that the function is called from recording replay (`b3RecGetLiveCompound`) where `prefix` and `fileName` come from file data, and a truncated path could be used to load a malicious replacement file.

### Severity Justification

Medium because `snprintf` prevents actual memory corruption, but the truncation behavior is a logic bug that could have security implications.

### Recommendation

- Check `strlen(prefix) + strlen(fileName) < sizeof(buffer)` and return NULL if it would truncate.
- Or use dynamic allocation for the path.

---

## Finding 5: Unchecked Pointer Arithmetic in Compound Accessors — Type Confusion

**File:** `/workspace/src/compound.c`  
**Lines:** 79–118 (and similar in `b3GetCompoundCapsule`, `b3GetCompoundSphere`)  
**Severity:** HIGH

### Vulnerable Code

```c
b3CompoundHull b3GetCompoundHull( const b3CompoundData* compound, int index )
{
    B3_ASSERT( 0 <= index && index < compound->hullCount && compound->hullOffset > 0 );
    // ...
    const b3HullInstance* hullInstances = (const b3HullInstance*)( (intptr_t)compound + compound->hullOffset );
    uint32_t hullOffset = hullInstances[index].hullOffset;
    B3_ASSERT( hullOffset >= compound->hullOffset + compound->hullCount * sizeof( b3HullInstance ) );
    result.hull = (const b3HullData*)( (intptr_t)compound + hullOffset );
    // ...
}
```

### Issue

1. **`B3_ASSERT` is compiled out in release builds.** In release mode (`NDEBUG` defined), no bounds checking occurs whatsoever.

2. **`hullInstances[index].hullOffset`** is an attacker-controlled value from the serialized compound data. It is used directly as a byte offset to construct a `b3HullData*` pointer. If this offset points outside the allocated buffer, subsequent use of the hull (accessing `hull->vertexCount`, `hull->byteCount`, etc.) reads arbitrary memory.

3. **Double indirection amplifies the attack:** First the `hullOffset` field in the instances array is used, then the hull data itself contains further offsets (`vertexOffset`, `edgeOffset`, etc.) that are used to access sub-arrays. This provides a chain of attacker-controlled pointer arithmetic.

### Attack Path

1. Craft a compound binary blob with a valid header.
2. Set `hullInstances[0].hullOffset` to point at a heap metadata area or other interesting memory.
3. When the engine traverses the hull for collision detection, it reads faces, edges, and vertices from attacker-chosen memory locations.

### Recommendation

All offset accesses from deserialized data must be bounds-checked against `compound->byteCount` in release builds (not just asserts). Consider a validation pass in `b3ConvertBytesToCompound` that walks all offsets and counts.

---

## Finding 6: Missing `nodeCapacity` vs. File Size Consistency Check in `b3DynamicTree_Load`

**File:** `/workspace/src/dynamic_tree.c`  
**Lines:** 2155–2165  
**Severity:** MEDIUM

### Vulnerable Code

```c
if ( tree.nodeCapacity > 0 )
{
    tree.nodes = (b3TreeNode*)b3Alloc( tree.nodeCapacity * sizeof( b3TreeNode ) );
    readCount = (int)fread( tree.nodes, sizeof( b3TreeNode ), tree.nodeCapacity, file );
    if ( readCount != tree.nodeCapacity )
    {
        b3Free( tree.nodes, tree.nodeCapacity * sizeof( b3TreeNode ) );
        fclose( file );
        memset( &tree, 0, sizeof( b3DynamicTree ) );
        return tree;
    }
```

### Issue

The code reads `sizeof(b3DynamicTree)` bytes for the header, then blindly allocates and reads `nodeCapacity * sizeof(b3TreeNode)` more bytes. There is no check that the file actually contains this much data before calling `b3Alloc`. A malicious file could declare `nodeCapacity = 1000000000`, causing:

1. A ~64 GB allocation attempt (DoS via OOM).
2. If the allocator returns a valid pointer (e.g., overcommit on Linux), `fread` would read less data than expected, and the partial-read check would catch it — but only after committing pages and potentially killing the process.

### Recommendation

- Compute expected file size: `sizeof(b3DynamicTree) + nodeCapacity * sizeof(b3TreeNode)`.
- Compare against actual file size (use `fseek`/`ftell` before reading).
- Add a reasonable upper bound (e.g., 16M nodes ≈ 1 GB).

---

## Finding 7: Trusting `compound->tree.nodeCapacity` from Deserialized Data

**File:** `/workspace/src/compound.c`  
**Lines:** 641–667 (in `b3ConvertBytesToCompound`) and line 52 (in `b3GetCompoundNodes`)  
**Severity:** HIGH

### Vulnerable Code

```c
// b3ConvertBytesToCompound sets:
compound->tree.nodes = (b3TreeNode*)( (intptr_t)compound + compound->nodeOffset );
// Then later in b3ComputeCompoundAABB (line 674):
int root = shape->tree.root;
b3AABB aabb = nodes[root].aabb;
```

### Issue

The `tree.root` index, `tree.nodeCapacity`, and `tree.nodeCount` are all read from the serialized compound blob without validation. When `b3DynamicTree_Query` or `b3ComputeCompoundAABB` is called on the deserialized compound tree, it uses `tree.root` as an array index into the nodes array that starts at `compound + nodeOffset`. If `root` exceeds the actual number of nodes that fit between `nodeOffset` and `byteCount`, the access is out of bounds.

### Attack Path

Set `tree.root = 99999` in a compound blob where the node array only has 10 nodes → out-of-bounds read → information leak or crash.

### Recommendation

Validate in `b3ConvertBytesToCompound`:
- `nodeOffset + tree.nodeCapacity * sizeof(b3TreeNode) <= byteCount`
- `tree.root == B3_NULL_INDEX || (tree.root >= 0 && tree.root < tree.nodeCapacity)`

---

## Finding 8: `b3CreateHeightField` Integer Overflow in `byteCount` Calculation

**File:** `/workspace/src/height_field.c`  
**Lines:** 102–126  
**Severity:** MEDIUM

### Vulnerable Code

```c
int heightCount = columnCount * rowCount;
// ...
size_t byteCount = b3AlignUp8( sizeof( b3HeightFieldData ) );
int heightsOffset = (int)byteCount;
byteCount += b3AlignUp8( heightCount * sizeof( uint16_t ) );
int materialOffset = (int)byteCount;
byteCount += b3AlignUp8( cellCount * sizeof( uint8_t ) );
int flagsOffset = (int)byteCount;
byteCount += b3AlignUp8( triangleCount * sizeof( uint8_t ) );

b3HeightFieldData* hf = (b3HeightFieldData*)b3Alloc( byteCount );
```

### Issue

While `b3CreateHeightField` (the construction path) receives user-provided `columnCount` and `rowCount`:
1. `int heightCount = columnCount * rowCount` can overflow `int` silently.
2. `heightCount * sizeof(uint16_t)` can overflow `size_t` on 32-bit.
3. There is only an `B3_ASSERT( heightCount >= 4 )` which is compiled out in release.

This is exploitable when applications pass untrusted dimensions (e.g., from a level editor file or network data) to `b3CreateHeightField`.

### Recommendation

- Add runtime checks: `if (columnCount <= 1 || rowCount <= 1) return NULL;`
- Add overflow check: `if (columnCount > INT_MAX / rowCount) return NULL;`
- Bound dimensions to a reasonable maximum.

---

## Finding 9: `b3DynamicTree_Load` Trusts Serialized Pointer Fields

**File:** `/workspace/src/dynamic_tree.c`  
**Lines:** 2141, 2179–2184  
**Severity:** LOW (mitigated)

### Vulnerable Code

```c
int readCount = (int)fread( &tree, sizeof( b3DynamicTree ), 1, file );
// tree now contains whatever was in the file, including pointer fields:
// tree.nodes, tree.leafIndices, tree.leafBoxes, etc.
// ...
// Later they are overwritten:
tree.leafIndices = NULL;
tree.leafBoxes = NULL;
tree.leafCenters = NULL;
tree.binIndices = NULL;
tree.rebuildCapacity = 0;
```

### Issue

The `fread` reads the entire `b3DynamicTree` struct from the file, including pointer fields (`nodes`, `leafIndices`, etc.). While `tree.nodes` is immediately overwritten with a freshly allocated pointer, and the other pointer fields are zeroed at lines 2180-2184, there is a brief window where the struct contains attacker-controlled pointer values. If any code path between the `fread` and the zeroing accesses these pointers (e.g., due to a future refactor), it would be a use-after-free or arbitrary read.

Currently mitigated by the immediate overwrite, but fragile.

### Recommendation

Zero the entire struct after reading only the non-pointer fields, or read fields individually instead of reading the whole struct.

---

## Summary Table

| # | Finding | File | Severity | Exploitability |
|---|---------|------|----------|----------------|
| 1 | No bounds validation on compound offsets/counts | compound.c:641-667 | CRITICAL | High — direct OOB from crafted file |
| 2 | Integer overflow in tree allocation size | dynamic_tree.c:2157 | HIGH | High on 32-bit targets |
| 3 | Integer overflow in height field dimensions | height_field.c:1543 | HIGH | High from crafted text file |
| 4 | Stack path truncation | core.c:325 | MEDIUM | Low — logic bug |
| 5 | Unchecked pointer arithmetic in accessors | compound.c:79-118 | HIGH | High — release builds have no checks |
| 6 | No file size vs. nodeCapacity consistency | dynamic_tree.c:2155 | MEDIUM | Medium — DoS |
| 7 | Trusting tree.root from serialized blob | compound.c:665 | HIGH | High — OOB array index |
| 8 | Integer overflow in height field construction | height_field.c:107 | MEDIUM | Medium — needs untrusted input |
| 9 | Briefly live attacker-controlled pointers | dynamic_tree.c:2141 | LOW | Low — currently mitigated |
