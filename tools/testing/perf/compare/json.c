/*
 * JSON: <crypto/json.h> beside the libraries a program could use instead,
 * and beside the backends it could be given next.
 *
 *   json [-t seconds] [-r rounds] [-o word]... [file.json]...
 *
 * Every table is one document. Three are made here, because what this tree
 * reads as JSON is keys: one JWK, a set of three of them, which is what an
 * issuer publishes, and a set of sixty-four. Their key material is random
 * and their shape is RFC 7517's. Any file named on the command line is
 * measured after them, and that is how the documents JSON parsers are
 * usually compared on get in: simdjson's jsonexamples/twitter.json, for one,
 * which the task "tweets" is written for.
 *
 * -o keeps the lines that contain a word, of the document, the task, the
 * library or the shape: `-o jwks -o simdjson`.
 *
 * Which libraries are in the build is run.sh's business. This file knows
 * them only by the HAVE_ it was compiled with.
 */
#define CMP_MAIN
#include "compare.h"

extern const struct contestants json_yyjson;
#ifdef HAVE_JANSSON
extern const struct contestants json_jansson;
#endif
#ifdef HAVE_SIMDJSON
extern const struct contestants json_simdjson, json_tape;
#endif

static const struct contestants *const sets[] = {
	&json_yyjson,
#ifdef HAVE_SIMDJSON
	&json_tape,
	&json_simdjson,
#endif
#ifdef HAVE_JANSSON
	&json_jansson,
#endif
};
#define NUM_SETS	(sizeof(sets) / sizeof(sets[0]))

static const char *const tasks[] = { "parse", "jwk", "jwks", "tweets",
                                     "walk" };

/* ---- the documents made here ------------------------------------------- */

static uint64_t rnd_state = 0x9e3779b97f4a7c15ull;

static uint64_t
rnd(void)
{
	rnd_state ^= rnd_state << 13;
	rnd_state ^= rnd_state >> 7;
	rnd_state ^= rnd_state << 17;
	return rnd_state;
}

struct text {
	char *p;
	size_t len, size;
};

static void
put(struct text *t, const char *s)
{
	size_t n = strlen(s);

	if (t->len + n + 1 > t->size) {
		t->size = (t->len + n + 1) * 2;
		t->p = (char *)realloc(t->p, t->size);
		if (!t->p)
			exit(1);
	}
	memcpy(t->p + t->len, s, n + 1);
	t->len += n;
}

/* @n characters of base64url, as a key's coordinates and moduli are */
static void
put_b64(struct text *t, unsigned int n)
{
	static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	        "abcdefghijklmnopqrstuvwxyz0123456789-_";
	char one[2] = { 0, 0 };

	while (n--) {
		one[0] = alphabet[rnd() & 63];
		put(t, one);
	}
}

/* an EC P-256 public key */
static void
make_jwk(struct cmp_doc *doc)
{
	struct text t = { NULL, 0, 0 };

	put(&t, "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"");
	put_b64(&t, 43);
	put(&t, "\",\"y\":\"");
	put_b64(&t, 43);
	put(&t, "\",\"use\":\"sig\",\"kid\":\"");
	put_b64(&t, 16);
	put(&t, "\"}");
	doc->name = "jwk, EC P-256";
	doc->bytes = cmp_padded(t.p, t.len);
	doc->len = t.len;
	free(t.p);
}

/* @n RSA-2048 public keys, as an OpenID Connect issuer lists them */
static void
make_jwks(struct cmp_doc *doc, unsigned int n, const char *name)
{
	struct text t = { NULL, 0, 0 };

	put(&t, "{\"keys\":[");
	for (unsigned int i = 0; i < n; i++) {
		put(&t, i ? ",\n" : "\n");
		put(&t, "  {\"kty\":\"RSA\",\"use\":\"sig\",\"alg\":\"RS256\","
		        "\"kid\":\"");
		put_b64(&t, 27);
		put(&t, "\",\n   \"n\":\"");
		put_b64(&t, 342);
		put(&t, "\",\n   \"e\":\"AQAB\"}");
	}
	put(&t, "\n]}\n");
	doc->name = name;
	doc->bytes = cmp_padded(t.p, t.len);
	doc->len = t.len;
	free(t.p);
}

int
main(int argc, char **argv)
{
	const char *files[64];
	struct cmp_doc docs[3 + 64];
	unsigned int ndocs = 0;
	int nfiles = cmp_options(argc, argv, files, 64);

	if (nfiles < 0) {
		fprintf(stderr, "usage: %s [-t seconds] [-r rounds] "
		        "[-o word]... [file.json]...\n", argv[0]);
		return 2;
	}
	make_jwk(&docs[ndocs++]);
	make_jwks(&docs[ndocs++], 3, "jwks, 3 RSA-2048 keys");
	make_jwks(&docs[ndocs++], 64, "jwks, 64 RSA-2048 keys");
	for (int i = 0; i < nfiles; i++) {
		if (cmp_load(files[i], &docs[ndocs])) {
			fprintf(stderr, "%s: cannot read %s\n", argv[0],
			        files[i]);
			return 2;
		}
		ndocs++;
	}

	printf("JSON: ns per document, best of %u rounds of %.2f s\n",
	       cmp_rounds, cmp_secs);
	printf("built with:");
	for (unsigned int s = 0; s < NUM_SETS; s++)
		if (sets[s]->version)
			printf("%s %s", s ? "," : "", sets[s]->version);
	printf("\n\"padded\": reads past the document, into %u bytes the "
	       "caller has to own\n", CMP_PADDING);

	for (unsigned int d = 0; d < ndocs; d++) {
		printf("\n%s (%zu bytes)\n", docs[d].name, docs[d].len);
		for (unsigned int t = 0; t < sizeof(tasks) / sizeof(tasks[0]);
		     t++)
			cmp_task(tasks[t], &docs[d], sets, NUM_SETS);
		free(docs[d].bytes);
	}
	if (cmp_failed)
		printf("\n%u contestant(s) gave a different answer: their "
		       "times are not comparable\n", cmp_failed);
	return cmp_failed ? 1 : 0;
}
