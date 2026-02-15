/*
 * SHA-1 Hash Function (FIPS 180-1, RFC 3174)
 */

#include <hpc/compiler.h>
#include <hpc/cpu.h>
#include <hpc/mem/unaligned.h>
#include <string.h>
#include <crypto/cleanse.h>

#ifndef SHA1_SCOPE
#define SHA1_SCOPE
#endif

#define SHA1_MSG_SIZE 20
#define SHA1_BLK_SIZE 64

/*
 * The caller's type, and this backend's working state.
 *
 * They are two names for one block of memory: struct sha1 is what callers
 * embed and what the entry points below take, and struct sha1_ctx is the shape
 * this file reads it in. sha1/built-in.h defines the first, mirroring the
 * second field for field, and that is the arrangement sha2 (sha256_ctx) and
 * sha3 (struct sha3_ctx) already use — it is what lets this file be compiled
 * on its own under CONFIG_CC_OPTIMIZE_FOR_SIZE rather than only included.
 */
struct sha1;

struct sha1_ctx {
	u32 h0,h1,h2,h3,h4;
	u32 nblocks;
	u8 buf[SHA1_BLK_SIZE];
	int count;
	u8 hash[SHA1_MSG_SIZE];
};

SHA1_SCOPE void
sha1_init(struct sha1 *ctx)
{
	struct sha1_ctx *sha1 = (struct sha1_ctx *)ctx;

	sha1->h0 = 0x67452301;
	sha1->h1 = 0xefcdab89;
	sha1->h2 = 0x98badcfe;
	sha1->h3 = 0x10325476;
	sha1->h4 = 0xc3d2e1f0;
	sha1->nblocks = 0;
	sha1->count = 0;
}

static void
sha1_transform(struct sha1_ctx *sha1, const u8 *data)
{
	u32 a,b,c,d,e,tm;
	u32 x[16];

	a = sha1->h0;
	b = sha1->h1;
	c = sha1->h2;
	d = sha1->h3;
	e = sha1->h4;
	
#ifdef CPU_BIG_ENDIAN
	memcpy(x, data, 64);
#else
	for (int i=0; i<16; i++)
		x[i] = get_u32_be(data+4*i);
#endif


#define K1  0x5A827999L
#define K2  0x6ED9EBA1L
#define K3  0x8F1BBCDCL
#define K4  0xCA62C1D6L
#define F1(x,y,z)   ( z ^ ( x & ( y ^ z ) ) )
#define F2(x,y,z)   ( x ^ y ^ z )
#define F3(x,y,z)   ( ( x & y ) | ( z & ( x | y ) ) )
#define F4(x,y,z)   ( x ^ y ^ z )


#define M(i) ( tm =   x[i&0x0f] ^ x[(i-14)&0x0f] \
		    ^ x[(i-8)&0x0f] ^ x[(i-3)&0x0f] \
	       , (x[i&0x0f] = rol(tm, 1)) )

#define R(a,b,c,d,e,f,k,m)  do { e += rol( a, 5 )     \
				      + f( b, c, d )  \
				      + k	      \
				      + m;	      \
				 b = rol( b, 30 );    \
			       } while(0)
  R( a, b, c, d, e, F1, K1, x[ 0] );
  R( e, a, b, c, d, F1, K1, x[ 1] );
  R( d, e, a, b, c, F1, K1, x[ 2] );
  R( c, d, e, a, b, F1, K1, x[ 3] );
  R( b, c, d, e, a, F1, K1, x[ 4] );
  R( a, b, c, d, e, F1, K1, x[ 5] );
  R( e, a, b, c, d, F1, K1, x[ 6] );
  R( d, e, a, b, c, F1, K1, x[ 7] );
  R( c, d, e, a, b, F1, K1, x[ 8] );
  R( b, c, d, e, a, F1, K1, x[ 9] );
  R( a, b, c, d, e, F1, K1, x[10] );
  R( e, a, b, c, d, F1, K1, x[11] );
  R( d, e, a, b, c, F1, K1, x[12] );
  R( c, d, e, a, b, F1, K1, x[13] );
  R( b, c, d, e, a, F1, K1, x[14] );
  R( a, b, c, d, e, F1, K1, x[15] );
  R( e, a, b, c, d, F1, K1, M(16) );
  R( d, e, a, b, c, F1, K1, M(17) );
  R( c, d, e, a, b, F1, K1, M(18) );
  R( b, c, d, e, a, F1, K1, M(19) );
  R( a, b, c, d, e, F2, K2, M(20) );
  R( e, a, b, c, d, F2, K2, M(21) );
  R( d, e, a, b, c, F2, K2, M(22) );
  R( c, d, e, a, b, F2, K2, M(23) );
  R( b, c, d, e, a, F2, K2, M(24) );
  R( a, b, c, d, e, F2, K2, M(25) );
  R( e, a, b, c, d, F2, K2, M(26) );
  R( d, e, a, b, c, F2, K2, M(27) );
  R( c, d, e, a, b, F2, K2, M(28) );
  R( b, c, d, e, a, F2, K2, M(29) );
  R( a, b, c, d, e, F2, K2, M(30) );
  R( e, a, b, c, d, F2, K2, M(31) );
  R( d, e, a, b, c, F2, K2, M(32) );
  R( c, d, e, a, b, F2, K2, M(33) );
  R( b, c, d, e, a, F2, K2, M(34) );
  R( a, b, c, d, e, F2, K2, M(35) );
  R( e, a, b, c, d, F2, K2, M(36) );
  R( d, e, a, b, c, F2, K2, M(37) );
  R( c, d, e, a, b, F2, K2, M(38) );
  R( b, c, d, e, a, F2, K2, M(39) );
  R( a, b, c, d, e, F3, K3, M(40) );
  R( e, a, b, c, d, F3, K3, M(41) );
  R( d, e, a, b, c, F3, K3, M(42) );
  R( c, d, e, a, b, F3, K3, M(43) );
  R( b, c, d, e, a, F3, K3, M(44) );
  R( a, b, c, d, e, F3, K3, M(45) );
  R( e, a, b, c, d, F3, K3, M(46) );
  R( d, e, a, b, c, F3, K3, M(47) );
  R( c, d, e, a, b, F3, K3, M(48) );
  R( b, c, d, e, a, F3, K3, M(49) );
  R( a, b, c, d, e, F3, K3, M(50) );
  R( e, a, b, c, d, F3, K3, M(51) );
  R( d, e, a, b, c, F3, K3, M(52) );
  R( c, d, e, a, b, F3, K3, M(53) );
  R( b, c, d, e, a, F3, K3, M(54) );
  R( a, b, c, d, e, F3, K3, M(55) );
  R( e, a, b, c, d, F3, K3, M(56) );
  R( d, e, a, b, c, F3, K3, M(57) );
  R( c, d, e, a, b, F3, K3, M(58) );
  R( b, c, d, e, a, F3, K3, M(59) );
  R( a, b, c, d, e, F4, K4, M(60) );
  R( e, a, b, c, d, F4, K4, M(61) );
  R( d, e, a, b, c, F4, K4, M(62) );
  R( c, d, e, a, b, F4, K4, M(63) );
  R( b, c, d, e, a, F4, K4, M(64) );
  R( a, b, c, d, e, F4, K4, M(65) );
  R( e, a, b, c, d, F4, K4, M(66) );
  R( d, e, a, b, c, F4, K4, M(67) );
  R( c, d, e, a, b, F4, K4, M(68) );
  R( b, c, d, e, a, F4, K4, M(69) );
  R( a, b, c, d, e, F4, K4, M(70) );
  R( e, a, b, c, d, F4, K4, M(71) );
  R( d, e, a, b, c, F4, K4, M(72) );
  R( c, d, e, a, b, F4, K4, M(73) );
  R( b, c, d, e, a, F4, K4, M(74) );
  R( a, b, c, d, e, F4, K4, M(75) );
  R( e, a, b, c, d, F4, K4, M(76) );
  R( d, e, a, b, c, F4, K4, M(77) );
  R( c, d, e, a, b, F4, K4, M(78) );
  R( b, c, d, e, a, F4, K4, M(79) );

	sha1->h0 += a;
	sha1->h1 += b;
	sha1->h2 += c;
	sha1->h3 += d;
	sha1->h4 += e;
	/* the block itself, which may be a key */
	crypto_cleanse(x, sizeof(x));
}

SHA1_SCOPE void
sha1_update(struct sha1 *ctx, const u8 *buf, unsigned int len)
{
	struct sha1_ctx *sha1 = (struct sha1_ctx *)ctx;

	if (sha1->count == 64) {
		sha1_transform( sha1, sha1->buf );
		sha1->count = 0;
		sha1->nblocks++;
	}

	if( !buf )
		return;

	if( sha1->count ) {
		for( ; len && sha1->count < 64; len-- )
			sha1->buf[sha1->count++] = *buf++;
		sha1_update( (struct sha1 *)sha1, NULL, 0 );
		if( !len )
			return;
	}

	while( len >= 64 ) {
		sha1_transform( sha1, buf );
		sha1->count = 0;
		sha1->nblocks++;
		len -= 64;
		buf += 64;
	}

	for( ; len && sha1->count < 64; len-- )
		sha1->buf[sha1->count++] = *buf++;
}

SHA1_SCOPE void
sha1_final(struct sha1 *ctx, u8 *digest)
{
	struct sha1_ctx *sha1 = (struct sha1_ctx *)ctx;

	u8 *p;

	sha1_update(ctx, NULL, 0);

	u32 t = sha1->nblocks;
	u32 lsb = t << 6;
	u32 msb = t >> 26;
 
	t = lsb;
	if ((lsb += sha1->count) < t)
		msb++;
  
	t = lsb;
	lsb <<= 3;
	msb <<= 3;
	msb |= t >> 29;

	if (sha1->count < 56) {
		sha1->buf[sha1->count++] = 0x80;
		while (sha1->count < 56)
			sha1->buf[sha1->count++] = 0;
	} else {
		sha1->buf[sha1->count++] = 0x80; 
		while (sha1->count < 64)
			sha1->buf[sha1->count++] = 0;
		sha1_update((struct sha1*)sha1, NULL, 0);
		memset(sha1->buf, 0, 56); 
	}
  
	sha1->buf[56] = msb >> 24;
	sha1->buf[57] = msb >> 16;
	sha1->buf[58] = msb >>  8;
	sha1->buf[59] = msb	   ;
	sha1->buf[60] = lsb >> 24;
	sha1->buf[61] = lsb >> 16;
	sha1->buf[62] = lsb >>  8;
	sha1->buf[63] = lsb	   ;
	sha1_transform( sha1, sha1->buf );

	p = sha1->buf;
#define X(a) do { put_u32_be(p, sha1->h##a); p += 4; } while(0)
	X(0);
	X(1);
	X(2);
	X(3);
	X(4);
#undef X
	memcpy(digest, sha1->buf, SHA1_MSG_SIZE);
}

SHA1_SCOPE void
sha1_hash(const u8 *buf, unsigned int len, u8 *out)
{
	struct sha1_ctx sha1;
	sha1_init((struct sha1 *)&sha1);
	sha1_update((struct sha1*)&sha1, buf, len);
	sha1_final((struct sha1 *)&sha1, out);
}
