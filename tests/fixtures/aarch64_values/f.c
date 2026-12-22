/* Case F: DDisasm trusts the coincidental "x > 13" and lifts 14 of 16 entries. Widening resizes only those 14. */
#include <stdio.h>
#include <stdlib.h>
__attribute__((noinline,cold)) unsigned coldf(unsigned a) { __asm__ volatile("" : "+r"(a)); return a * 31 + 17; }
__attribute__((noinline)) unsigned f(const unsigned *p, unsigned y) {
  unsigned x = p[0] & 15, z = y ^ 9;
  if (x > 13) y = coldf(y);
  switch (x) {
    case 0: y = y * 3 + z; break;    case 1: y = y / 5 + 1; break;   case 2: y ^= z << 2; break;    case 3: y = (y << 3) + 7; break;
    case 4: y -= z * 8; break;       case 5: y %= 9; break;          case 6: y |= 10; break;        case 7: y = ~y + 11; break;
    case 8: y = y * y + 12; break;   case 9: y = (y >> 2) ^ z; break; case 10: y *= 14; break;      case 11: y = y / 15 + z; break;
    case 12: y ^= 16; break;         case 13: y -= 17; break;        case 14: y = y % 18 + z; break; case 15: y = (y | 19) * z; break;
  }
  return y ^ z;
}
const unsigned char zeros[64] = {0};
int main(int c, char **v) {
  unsigned lo = 0, n = c > 1 ? atoi(v[1]) : 14, s = 1;
  if (c > 2) lo = atoi(v[2]);
  for (unsigned i = lo; i < n; i++) s = s * 31 + f(&i, s);
  printf("%u\n", s + zeros[n & 63]);
}
