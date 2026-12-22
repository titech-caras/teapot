#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <setjmp.h>
#include <stdint.h>
typedef uint32_t u32; typedef uint64_t u64; typedef uint8_t u8; typedef uint16_t u16;
__attribute__((noinline)) u32 ext(u32 a){ __asm__ volatile("" : "+r"(a)); return a * 2654435761u ^ (a >> 7); }
__attribute__((noinline)) u64 ext64(u64 a){ __asm__ volatile("" : "+r"(a)); return a ^ (a << 9); }
__attribute__((noinline,cold)) u32 coldf(u32 a){ return ext(a) + 17; }
static jmp_buf jb;
__attribute__((noinline)) u32 f0(const u32 *p, u32 y, u32 cnt, u64 q) {
  u16 x; u32 i = 0, z = y ^ 9;
  for (i = 0; i < cnt; i++) {
  x = p[i];
  y = ext(y);
  if ((u32)x > 24) { return y; }
  if (z & 16) z += 13u;
  switch (x) {
  case 0: case 1:
    y = (y << 28) | (y >> 3);
    break;
  case 2: case 3:
    if (y & 4) y += 3u;
    y = y * 85u;
    y = y ^ 255u;
    break;
  case 4:
    if (__builtin_expect(z == 77000u, 0)) { z = coldf(z); }
    y = y | 7u;
    y = ext(y);
    break;
  case 5:
    if (__builtin_expect(y == 19635u, 0)) { y = coldf(y); }
    break;
  case 6:
    z /= 15u;
    return y + z;
  case 7:
    y = y | 85u;
    { volatile u32 t_ = y; y += t_; }
    break;
  case 8:
    y = ext(y);
    y = y | 3u;
    z = z | 255u;
    /* fallthrough */
  case 9:
    if ((y & 7) == 3) continue;
    __asm__ volatile("eor %w0, %w0, #1" : "+r"(z) : : "cc");
    { volatile u32 t_ = z; z += t_; }
    break;
  case 10:
    if ((y & 7) == 6) continue;
    break;
  case 11:
    if ((y & 7) == 7) continue;
    continue;
  case 12:
    q ^= ext64(q + y);
    y = y + 5u;
    break;
  case 13:
    z = z | 17u;
    y = y ^ 65537u;
    break;
  case 14:
    if (__builtin_expect(y == 5046349u, 0)) { y = coldf(y); }
    /* fallthrough */
  case 15:
    y = ext(y);
    continue;
  case 16:
    z = z + 255u;
    break;
  case 17:
    y /= 5u;
    break;
  case 18:
    y /= 49u;
    break;
  case 19:
    y = (y << 8) | (y >> 3);
    break;
  case 20:
    if ((y & 7) == 3) continue;
    /* fallthrough */
  case 21:
    z = z ^ 3u;
    break;
  case 22:
    if ((y & 63) == 43) goto out;
    if ((y & 7) == 6) continue;
    y = y - 3u;
    break;
  case 23:
    y = y * 5u;
    break;
  default: __builtin_unreachable();
  }
  if (y & 32) y += 255u;
  }
  out:; return y ^ z ^ (u32)q;
}
__attribute__((noinline)) u32 f1(const u32 *p, u32 y, u32 cnt, u64 q) {
  u16 x; u32 i = 0, z = y ^ 9;
  for (i = 0; i < cnt; i++) {
  x = p[i];
  q ^= ext64(q + y);
  if ((u32)x > 135) { coldf(y); goto out; }
  switch (x) {
  case 108:
    z = (z << 21) | (z >> 3);
    break;
  case 109:
    if ((y & 7) == 7) continue;
    break;
  case 120:
    { volatile u32 t_ = y; y += t_; }
    z = ext(z);
    break;
  case 104:
    y = y * 17u;
    return y + z;
  case 113: case 100:
    y = y ^ 13u;
    z = ext(z);
    break;
  case 106:
    y = ext(y);
    y = y ^ 5u;
    continue;
  case 105:
    q ^= ext64(q + y);
    if (y & 4) y += 65537u;
    z = z | 3u;
    continue;
  case 101:
    y = y - 13u;
    break;
  case 112:
    if ((y & 63) == 8) goto out;
    y = y + 65537u;
    y = y | 13u;
    break;
  case 119:
    z = z + 13u;
    y = y + 17u;
    break;
  case 121:
    y = (y << 12) | (y >> 3);
    { volatile u32 t_ = z; z += t_; }
    /* fallthrough */
  case 118: case 103:
    y = y + 3u;
    break;
  case 122:
    __asm__ volatile("eor %w0, %w0, #1" : "+r"(y) : : "cc");
    z = z ^ 7u;
    y /= 4u;
    break;
  case 117:
    if ((y & 63) == 43) goto out;
    break;
  case 123: case 115:
    __asm__ volatile("eor %w0, %w0, #1" : "+r"(z) : : "cc");
    if ((z & 63) == 34) goto out;
    y = y + 65537u;
    break;
  case 114:
    z = z + 5u;
    z = ext(z);
    z /= 55u;
    break;
  case 107:
    if ((z & 7) == 2) continue;
    break;
  case 110:
    if ((z & 7) == 5) continue;
    break;
  case 111: case 102:
    y = y | 3u;
    break;
  case 116:
    y = y | 1000u;
    break;
  default: return y;
  }
  q ^= ext64(q + y);
  }
  out:; return y ^ z ^ (u32)q;
}
__attribute__((noinline)) u32 f2(const u32 *p, u32 y, u32 cnt, u64 q) {
  int x; u32 i = 0, z = y ^ 9;
  x = p[i];
  y = y | 1000u;
  switch (x) {
  case 4:
    if (__builtin_expect(y == 385u, 0)) { y = coldf(y); }
    break;
  case 15:
    q ^= ext64(q + y);
    y = y - 3u;
    y = y | 5u;
    break;
  case 9:
    z = z - 13u;
    return y + z;
  case 11:
    y = y * 3u;
    break;
  case 5:
    z = z + 3u;
    y = y + 13u;
    z = z ^ 1000u;
    break;
  case 0:
    { volatile u32 t_ = z; z += t_; }
    return y + z;
  case 3:
    z = z | 255u;
    break;
  case 7:
    if (__builtin_expect(y == 6545u, 0)) { y = coldf(y); }
    return y + z;
  case 14:
    y = y ^ 65537u;
    break;
  case 12: case 13:
    y /= 58u;
    break;
  case 8:
    __asm__ volatile("eor %w0, %w0, #1" : "+r"(y) : : "cc");
    break;
  case 6: case 2:
    y += 17u;
    break;
  case 10:
    z = (z << 3) | (z >> 3);
    y = y ^ 13u;
    z = ext(z);
    break;
  case 1:
    z = z + 3u;
    break;
  default: return y;
  }
  { volatile u32 t_ = y; y += t_; }
  out:; return y ^ z ^ (u32)q;
}
const u16 arr0[40] = {4,2,0,4,5,0,5,2,1,5,4,3,5,5,1,3,3,5,0,0,3,1,5,3,0,4,0,1,4,5,1,5,0,4,1,3,5,5,3,1};
const u8 arr1[11] = {165,96,32,11,122,118,126,105,75,66,97};
const u16 arr2[24] = {58,0,125,77,70,125,82,49,178,55,167,85,59,136,9,185,142,84,78,87,117,143,3,83};
int main(int argc, char **argv) {
  u32 s = argc, in[512]; u64 in64[512]; u32 rr = 12345 + argc;
  for (int i = 0; i < 512; i++) { rr = rr * 1103515245u + 12345u; in[i] = i < 24 ? i + 0 : (rr >> 8) % 24 + 0; in64[i] = in[i]; }
  for (int i = 0; i < 300; i++) { s = s * 31 + f0(in + i, s, 1 + (i * 7) % 60, s); } printf("f0 %u\n", s);
  for (int i = 0; i < 512; i++) { s = s * 31 + f0(in + i, s, 1, s); } printf("f0 %u\n", s);
  for (int i = 0; i < 512; i++) { rr = rr * 1103515245u + 12345u; in[i] = i < 24 ? i + 100 : (rr >> 8) % 24 + 100; in64[i] = in[i]; }
  for (int i = 24; i < 512; i += 17) { in[i] = rr ^ i; in64[i] = ((u64)rr << 29) + i % 54; rr = rr * 69069u + 1; }
  for (int i = 0; i < 300; i++) { s = s * 31 + f1(in + i, s, 1 + (i * 7) % 60, s); } printf("f1 %u\n", s);
  for (int i = 0; i < 512; i++) { s = s * 31 + f1(in + i, s, 1, s); } printf("f1 %u\n", s);
  for (int i = 0; i < 512; i++) { rr = rr * 1103515245u + 12345u; in[i] = i < 16 ? i + 0 : (rr >> 8) % 16 + 0; in64[i] = in[i]; }
  for (int i = 16; i < 512; i += 17) { in[i] = rr ^ i; in64[i] = ((u64)rr << 29) + i % 46; rr = rr * 69069u + 1; }
  for (int i = 0; i < 300; i++) { s = s * 31 + f2(in + i, s, 1 + (i * 7) % 60, s); } printf("f2 %u\n", s);
  for (int i = 0; i < 512; i++) { s = s * 31 + f2(in + i, s, 1, s); } printf("f2 %u\n", s);
  { volatile const u16 *p = arr0; for (int i = 0; i < 40; i++) printf("%u ", (unsigned)p[i]); printf("\n"); }
  { volatile const u8 *p = arr1; for (int i = 0; i < 11; i++) printf("%u ", (unsigned)p[i]); printf("\n"); }
  { volatile const u16 *p = arr2; for (int i = 0; i < 24; i++) printf("%u ", (unsigned)p[i]); printf("\n"); }
  return 0;
}
