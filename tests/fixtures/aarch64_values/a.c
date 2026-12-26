/* BIO-style control function (compare OpenSSL mem_ctrl). The range check admits 41 commands; the switch handles 20 and
   declares the rest unreachable. The compare bounds the index, not the table. */
#include <stdio.h>
#include <stdlib.h>
struct buf { long len; long cap; unsigned char *data; long off; };
struct bio { int pad[12]; unsigned flags; int shut; struct buf *b[2]; long num; long (*cb)(struct bio *, long); };
static long plus(struct bio *s, long v) { return v + s->shut; }
__attribute__((noinline)) long note(struct bio *s, long v) { return s->cb(s, v) ^ 3; }
__attribute__((noinline)) long ctrl(struct bio *s, unsigned cmd, long num, unsigned char *ptr, long a, long b, long c, long d) {
  struct buf *bm = s->b[s->flags >> 31], *bo = s->b[s->flags >> 31 ^ 1];
  long rem = bo->len == bm->len ? 0 : bo->len - bm->len, cap = bm->cap ^ a, off = bo->off + b, k1 = bm->off ^ c, k2 = bo->cap - d;
  if (cmd > 40) return rem;
  switch (cmd) {
    case 1: return rem == 0;
    case 2: s->num = num; return cap;
    case 3: return s->num + 3 + off;
    case 4: bm->len = num; return note(s, rem) + off;
    case 5: return cap - num;
    case 6: s->shut = (int)num; return 1;
    case 7: return s->shut + off;
    case 8: s->flags |= 0x80000000; return 9;
    case 9: s->flags &= ~0x80000000; return 10;
    case 10: bo->cap += num; return bo->cap + cap;
    case 11: ptr[0] = (unsigned char)num; return 4;
    case 12: return note(s, k1) - k2;
    case 13: return note(s, num ^ rem) + k1;
    case 14: return bm->len * 3 + off;
    case 15: bm->data = ptr; return 16;
    case 16: return bm->data != 0;
    case 17: return note(s, cap) / 3;
    case 18: return k2 + num - 19;
    case 19: s->num ^= 20; return s->num;
    case 0: abort(); /* no command */
    default: __builtin_unreachable();
  }
}
const unsigned char modes[24] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
int main(int c, char **v) {
  struct buf x = {40, 100, 0, 3}, y = {7, 50, 0, 9}; unsigned char p[8] = {0}; struct bio s = {{0}, 0, 0, {&x, &y}, 5, plus}; long r = c;
  for (int k = 0; k < 200; k++) r = r * 31 + ctrl(&s, 1 + (unsigned)(k * 7 + c) % 19, r % 1000, p, k, r, k + 3, r ^ 5);
  r += ctrl(&s, 77, 0, p, 1, 2, 3, 4);
  volatile const unsigned char *q = modes; unsigned sum = 0;
  for (int i = 0; i < 24; i++) { printf("%d ", q[i]); sum += q[i]; }
  printf("\nresult %ld, sum of modes %u\n", r, sum);
  return 0;
}
