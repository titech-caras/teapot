/* Attacker input selects switch cases, natively and in simulation. */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
extern void probe(int where);
unsigned char *heap;
unsigned char lines[256 * 64];
volatile unsigned sum;
#define NI __attribute__((noinline))

/* A guarded table; every case shows the register tags right after the jump. */
NI int guarded(unsigned n, int y) {
  switch (n) {
    case 0: probe(0); return y * 3; case 1: probe(1); return y ^ 5; case 2: probe(2); return y - 77; case 3: probe(3); return y / 7;
    case 4: probe(4); return y | 9; case 5: probe(5); return ~y; case 6: probe(6); return y << 3; case 7: probe(7); return y % 11;
    case 8: probe(8); return y * y; case 9: probe(9); return y & 14; case 10: probe(10); return y >> 2; case 11: probe(11); return 5 - y;
    case 12: probe(12); return y / 19; case 13: probe(13); return -y; case 14: probe(14); return y ^ 99; case 15: probe(15); return y + 1000;
    default: return 1;
  }
}
/* The value that selects the case is a secret in simulation (heap[i] behind its bound). */
NI int secret(unsigned i, int y) {
  if (i >= 16) return 0;
  switch (heap[i] & 15) {
    case 0: return y * 3; case 1: return y ^ 5; case 2: return y - 77; case 3: return y / 7;
    case 4: return y | 9; case 5: return ~y; case 6: return y << 3; case 7: return y % 11;
    case 8: return y * y; case 9: return y & 14; case 10: return y >> 2; case 11: return 5 - y;
    case 12: return y / 19; case 13: return -y; case 14: return y ^ 99; case 15: return y + 1000;
    default: __builtin_unreachable();
  }
}
/* Only simulated: the jump must land, because the leak is inside a case. */
NI int inside(unsigned go, unsigned n, unsigned i, int y) {
  if (go != 1) return 0;
  switch (n) {
    case 0: return y * 3; case 1: return y ^ 5; case 2: return y - 77; case 3: return lines[heap[i] * 64];
    case 4: return y | 9; case 5: return ~y; case 6: return y << 3; case 7: return y % 11;
    case 8: return y * y; case 9: return y & 14; case 10: return y >> 2; case 11: return 5 - y;
    case 12: return y / 19; case 13: return -y; case 14: return y ^ 99; case 15: return y + 1000;
    default: return 1;
  }
}
int main(void) {
  unsigned char in[1024];
  heap = malloc(16);
  for (int i = 0; i < 16; i++) heap[i] = i;
  ssize_t got = read(0, in, sizeof in);
  for (int i = 0; i + 1 < got; i += 2) sum = sum * 31 + guarded(in[i], in[i + 1]);
  for (int i = 0; i + 1 < got; i += 2) sum = sum * 31 + secret(in[i], in[i + 1]);
  for (int i = 0; i + 3 < got; i += 4) sum = sum * 31 + inside(in[i], in[i + 1], in[i + 2], in[i + 3]);
  printf("sum %u\n", sum);
  return 0;
}
