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
/* As OpenSSL's evp_cipher_from_algorithm: with so many live values Clang jumps through X16, and no register is free. */
struct entry { int id; int *fn; };
struct method { int *slot[13]; };
NI int crowded(const struct entry *e, struct method *m, int y) {
  int a = 0, b = 0, c = 0, d = 0, f = 0;
  for (; e->id; e++)
    switch (e->id) {
      case 1: if (m->slot[1]) break; m->slot[1] = e->fn; a++; break;
      case 2: if (m->slot[2]) break; m->slot[2] = e->fn; b = 1; break;
      case 3: if (m->slot[3]) break; m->slot[3] = e->fn; c = 1; break;
      case 4: if (m->slot[4]) break; m->slot[4] = e->fn; d++; break;
      case 5: if (m->slot[5]) break; m->slot[5] = e->fn; d++; break;
      case 6: if (m->slot[6]) break; m->slot[6] = e->fn; break;
      case 7: if (m->slot[7]) break; m->slot[7] = e->fn; a++; break;
      case 8: if (m->slot[8]) break; m->slot[8] = e->fn; break;
      case 9: if (m->slot[9]) break; m->slot[9] = e->fn; f++; break;
      case 10: if (m->slot[10]) break; m->slot[10] = e->fn; f++; break;
      case 11: if (m->slot[11]) break; m->slot[11] = e->fn; break;
      case 12: if (m->slot[12]) break; m->slot[12] = e->fn; f = y; break;
    }
  for (int i = 1; i < 13; i++) a = a * 3 + (m->slot[i] ? *m->slot[i] : 1);
  return a + 3 * b + 5 * c + 7 * d + 11 * f;
}
int main(void) {
  unsigned char in[1024];
  heap = malloc(16);
  for (int i = 0; i < 16; i++) heap[i] = i;
  ssize_t got = read(0, in, sizeof in);
  for (int i = 0; i + 1 < got; i += 2) sum = sum * 31 + guarded(in[i], in[i + 1]);
  for (int i = 0; i + 1 < got; i += 2) sum = sum * 31 + secret(in[i], in[i + 1]);
  for (int i = 0; i + 3 < got; i += 4) sum = sum * 31 + inside(in[i], in[i + 1], in[i + 2], in[i + 3]);
  for (int i = 0; i + 8 < got; i += 8) {
    struct entry list[9] = {{0}};
    struct method m = {{0}};
    int numbers[8];
    for (int k = 0; k < 8; k++) numbers[k] = in[i + k], list[k] = (struct entry){1 + in[i + k] % 14, &numbers[k]};
    sum = sum * 31 + crowded(list, &m, in[i]);
  }
  printf("sum %u\n", sum);
  return 0;
}
