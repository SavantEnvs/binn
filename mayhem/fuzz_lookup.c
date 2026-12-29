// Fuzzes binn's keyed lookups on a validated buffer: binn_list_get_*/binn_map_get_*/binn_object_get_*
// (typed getters, binn_*_read, binn_*_get_value). Input layout: [1: key length][key bytes][binn buffer].
// The id/position is derived from the key bytes. The binn buffer is copied into an exact-size heap
// allocation. Per binn.h, lookups require a buffer that passed binn_is_valid_ex, so others are rejected.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include "../src/binn.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2) return -1;
  size_t klen = data[0];
  if (klen + 1 >= size) return -1;
  char key[256];
  memcpy(key, data + 1, klen);
  key[klen] = 0;
  unsigned int uid = 0;
  for (size_t i = 0; i < klen && i < 4; i++) uid = (uid << 8) | (unsigned char)key[i];
  int id = (int)uid;
  const uint8_t *bdata = data + 1 + klen;
  size_t bsize = size - 1 - klen;

  void *buf = malloc(bsize);
  if (!buf) return -1;
  memcpy(buf, bdata, bsize);

  int type = 0, count = 0, isize = (int)bsize;
  if (!binn_is_valid_ex(buf, &type, &count, &isize)) { free(buf); return -1; }

  binn value;
  int vtype, vsize;
  int pos = (id & 0x7) + 1;
  void *p;
  int i32; int64 i64; double d; char *s; void *blob; BOOL b;

  switch (type) {
  case BINN_LIST:
    binn_list_get_value(buf, pos, &value);
    binn_list_read(buf, pos, &vtype, &vsize);
    binn_list_get_int32(buf, pos, &i32);
    binn_list_get_int64(buf, pos, &i64);
    binn_list_get_double(buf, pos, &d);
    binn_list_get_bool(buf, pos, &b);
    binn_list_get_str(buf, pos, &s);
    binn_list_get_blob(buf, pos, &blob, &vsize);
    binn_list_get_list(buf, pos, &p);
    binn_list_get_map(buf, pos, &p);
    binn_list_get_object(buf, pos, &p);
    break;
  case BINN_MAP:
    binn_map_get_value(buf, id, &value);
    binn_map_read(buf, id, &vtype, &vsize);
    binn_map_get_int32(buf, id, &i32);
    binn_map_get_int64(buf, id, &i64);
    binn_map_get_double(buf, id, &d);
    binn_map_get_bool(buf, id, &b);
    binn_map_get_str(buf, id, &s);
    binn_map_get_blob(buf, id, &blob, &vsize);
    binn_map_get_list(buf, id, &p);
    binn_map_get_map(buf, id, &p);
    binn_map_get_object(buf, id, &p);
    break;
  case BINN_OBJECT:
    binn_object_get_value(buf, key, &value);
    binn_object_read(buf, key, &vtype, &vsize);
    binn_object_get_int32(buf, key, &i32);
    binn_object_get_int64(buf, key, &i64);
    binn_object_get_double(buf, key, &d);
    binn_object_get_bool(buf, key, &b);
    binn_object_get_str(buf, key, &s);
    binn_object_get_blob(buf, key, &blob, &vsize);
    binn_object_get_list(buf, key, &p);
    binn_object_get_map(buf, key, &p);
    binn_object_get_object(buf, key, &p);
    break;
  }
  free(buf);
  return 0;
}
