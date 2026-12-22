/* Case D: the same over-long bound in a shape base bba3405 already accepts (guard and index in the simplest form). */
#include <stdio.h>
#include <stdlib.h>
__attribute__((noinline)) unsigned f(unsigned x, unsigned y) {
  if (x > 31) return -1;
  switch (x) {
    case 0: abort();
    case 1: return y * 3 + 4;   case 2: return y / 5;    case 3: return y ^ 6;    case 4: return (y << 3) + 7;
    case 5: return y - 8;       case 6: return y % 9;    case 7: return y | 10;   case 8: return ~y + 11;
    case 9: return y * y + 12;  case 10: return y >> 2;  case 11: return y * 14;  case 12: return y / 15;
    case 13: return y ^ 16;     case 14: return y - 17;  case 15: return y % 18;  case 16: return y | 19;
    case 17: return ~y + 20;
    default: __builtin_unreachable();
  }
}
const unsigned char modes[24] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
int main(int c, char **v) {
  unsigned s = c;
  for (int i = 1; i < 18; i++) s = s * 31 + f(i, s);
  s += f(99, 1);
  volatile const unsigned char *p = modes;
  for (int i = 0; i < 24; i++) printf("%d ", p[i]);
  printf("%u\n", s);
}
