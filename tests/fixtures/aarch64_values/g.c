/* Case G (R4): over-long guard bound followed by a constant array of threes. Offset 3 from the base is the RET ending the first case block:
   not a block start, so base and R1 refuse; R4 splits there and accepts. */
#include <stdio.h>
#include <stdlib.h>
__attribute__((noinline)) unsigned f(unsigned x, unsigned y) {
  if (x > 31) return -1;
  switch (x) {
    case 0: return 7;
    case 1: return (y ^ 5) + 3;   case 2: return (y - 6) + 6;    case 3: return ((y << 3) + 7) + 9;    case 4: return (y | 8) + 12;
    case 5: return ((y >> 2) ^ 9) + 15;       case 6: return (y & 0xff0) + 18;    case 7: return (~y + 11) + 21;   case 8: return (y + 4) + 24;
    case 9: return (y ^ 5) + 27;  case 10: return (y - 6) + 30;  case 11: return ((y << 3) + 7) + 33;  case 12: return (y | 8) + 36;
    case 13: return ((y >> 2) ^ 9) + 39;     case 14: return (y & 0xff0) + 42;  case 15: return (~y + 11) + 45;  case 16: return (y + 4) + 48;
    case 17: return (y ^ 5) + 51;
    default: __builtin_unreachable();
  }
}
const unsigned char threes[24] = {3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3};
int main(int c, char **v) {
  unsigned s = c;
  for (int i = 0; i < 18; i++) s = s * 31 + f(i, s);
  s += f(99, 1);
  volatile const unsigned char *p = threes;
  for (int i = 0; i < 24; i++) printf("%d ", p[i]);
  printf("%u\n", s);
}
