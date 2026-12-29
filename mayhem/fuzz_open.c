// Fuzzes binn's secure deserializer: header/size validation (binn_is_valid_ex, binn_open_ex), binn_copy,
// then a bounded recursive walk of every list/map/object through the public iterators and pair readers
// (binn_read_pair, AdvanceDataPos). The input is copied into an exact-size heap buffer so ASan sees any
// read past the end that binn's own length checks miss.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include "../src/binn.h"

#define MAX_DEPTH 8

static int is_container(int t) { return t == BINN_LIST || t == BINN_MAP || t == BINN_OBJECT; }

static void walk(const void *ptr, int type, int depth) {
  binn_iter iter;
  binn value;
  char key[256];
  int id, vtype, vsize;

  if (depth > MAX_DEPTH) return;
  if (!binn_iter_init(&iter, ptr, type)) return;

  // value-returning iterators; recurse into nested containers
  if (type == BINN_LIST)
    while (binn_list_next(&iter, &value)) { if (is_container(value.type)) walk(value.ptr, value.type, depth + 1); }
  if (type == BINN_MAP)
    while (binn_map_next(&iter, &id, &value)) { if (is_container(value.type)) walk(value.ptr, value.type, depth + 1); }
  if (type == BINN_OBJECT)
    while (binn_object_next(&iter, key, &value)) { if (is_container(value.type)) walk(value.ptr, value.type, depth + 1); }

  // raw readers (binn_read_pair / AdvanceDataPos)
  if (binn_iter_init(&iter, ptr, type)) {
    if (type == BINN_LIST) while (binn_list_read_next(&iter, &vtype, &vsize)) { }
    if (type == BINN_MAP) while (binn_map_read_next(&iter, &id, &vtype, &vsize)) { }
    if (type == BINN_OBJECT) while (binn_object_read_next(&iter, key, &vtype, &vsize)) { }
  }
  int count = binn_count(ptr);
  if (count > 64) count = 64;
  for (int pos = 1; pos <= count + 1; pos++) {
    if (type == BINN_LIST) binn_list_get_value(ptr, pos, &value);
    if (type == BINN_MAP) binn_map_get_pair(ptr, pos, &id, &value);
    if (type == BINN_MAP) binn_map_read_pair(ptr, pos, &id, &vtype, &vsize);
    if (type == BINN_OBJECT) binn_object_read_pair(ptr, pos, key, &vtype, &vsize);
    if (type == BINN_OBJECT) binn_object_get_pair(ptr, pos, key, &value);
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0 || size > INT_MAX) return -1;
  void *buf = malloc(size);
  if (!buf) return -1;
  memcpy(buf, data, size);

  int type = 0, count = 0, bsize = (int)size;
  binn_is_valid_ex(buf, &type, &count, &bsize);

  binn *item = binn_open_ex(buf, (int)size);
  if (item) {
    walk(binn_ptr(item), binn_type(item), 0);
    binn *copy = binn_copy(binn_ptr(item));
    if (copy) {
      binn_size(copy);
      binn_free(copy);
    }
    binn_free(item);
  }
  free(buf);
  return 0;
}
