/*
 * What the two comparison tools here share: what a contestant is, how one is
 * timed, and how the table is written.
 *
 * tools/testing/perf measures this tree against itself, one shape of its own
 * code against another. What is measured here is this tree against the
 * libraries a program would otherwise reach for, which the tree neither
 * vendors nor links: they are found on the machine by run.sh, and a tool is
 * built from whichever of them are there.
 *
 * A comparison of parsers is only as good as the proof that they did the same
 * work, so a contestant does not return a time. It returns a checksum of what
 * it read out of the document, and the harness times it, and every contestant
 * that answers the same task over the same document has to return the same
 * one. One that returns another is reported and fails the run: it read
 * something else, or less, and its time means nothing beside the others.
 *
 * This header is C and C++ both, because some of the libraries are.
 */
#ifndef __CRYPTO_PERF_COMPARE_H__
#define __CRYPTO_PERF_COMPARE_H__

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * What every document handed to a contestant has after it: this many bytes of
 * zeroes that are not part of it. simdjson's faster entry points read that
 * far past the end, and a contestant that relies on it says so (CMP_PADDED),
 * because a caller that cannot promise it pays for a copy instead.
 */
#define CMP_PADDING	64

/* this tree's code: the line the others are measured against */
#define CMP_OURS	0x1
/* does part of the task only: timed, not checked, not ranked */
#define CMP_PART	0x2
/* reads up to CMP_PADDING bytes past the document */
#define CMP_PADDED	0x4
/* a design being tried, not something that exists to be used */
#define CMP_PROTO	0x8

struct contestant {
	const char *task;	/* the question, shared by all who answer it */
	const char *lib;	/* whose code answers                        */
	const char *how;	/* and in what shape, in a few words         */
	/* what it read out of @len bytes at @doc, folded: 0 for refused */
	uint64_t (*run)(const unsigned char *doc, size_t len);
	unsigned int flags;
};

/* a set of them, which is what each source file here exports */
struct contestants {
	const struct contestant *all;
	unsigned int count;
	const char *version;	/* "simdjson 5.6.1 (arm64)", for the heading */
};

/*
 * The checksum. It has to be cheap, or it is what gets measured: a hash of
 * every byte of every string costs more than the parsers it would be there
 * to compare, for a document that is mostly strings, which a key is. So a
 * string is folded as its length and its two ends, eight bytes of each. That
 * holds a contestant to having found the right string, and having it in
 * memory from end to end, for one multiplication.
 */
#define CMP_FOLD_INIT	0xcbf29ce484222325ull

static inline uint64_t
cmp_fold_u64(uint64_t h, uint64_t v)
{
	h = (h ^ v) * 0x9e3779b97f4a7c15ull;
	return h ^ (h >> 29);
}

static inline uint64_t
cmp_fold(uint64_t h, const void *bytes, size_t len)
{
	const unsigned char *p = (const unsigned char *)bytes;
	uint64_t head = 0, tail = 0;

	if (len >= 8) {
		memcpy(&head, p, 8);
		memcpy(&tail, p + len - 8, 8);
	} else {
		for (size_t i = 0; i < len; i++)
			head = head << 8 | p[i];
	}
	return cmp_fold_u64(h, len ^ (head << 21 | head >> 43) ^
	                       (tail << 43 | tail >> 21));
}

/* a double by what it is, which every correct parser agrees on to the bit */
static inline uint64_t
cmp_fold_double(uint64_t h, double d)
{
	uint64_t bits;

	memcpy(&bits, &d, sizeof(bits));
	return cmp_fold_u64(h, bits);
}

#ifdef __cplusplus
}
#endif

/* ---- the harness: for the file that has main() ------------------------- */

#ifdef CMP_MAIN

#include <stdio.h>
#include <stdlib.h>
#include <time.h>

struct cmp_doc {
	const char *name;
	unsigned char *bytes;	/* @len of them, then CMP_PADDING zeroes */
	size_t len;
};

static double cmp_secs = 0.2;		/* -t: the time given to one round  */
static unsigned int cmp_rounds = 5;	/* -r: rounds, of which the best is */
static const char *cmp_only[16];	/* words a line has to contain      */
static unsigned int cmp_num_only;
static unsigned int cmp_failed;

static inline double
cmp_now(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

/* the compiler is not to know what a contestant is given or what it said */
static inline const unsigned char *
cmp_opaque(const unsigned char *p)
{
	__asm__ volatile("" : "+r"(p));
	return p;
}

/* @len bytes with the padding after them; NULL when there is no memory */
static unsigned char *
cmp_padded(const void *bytes, size_t len)
{
	unsigned char *p = (unsigned char *)malloc(len + CMP_PADDING);

	if (!p)
		return NULL;
	if (len)
		memcpy(p, bytes, len);
	memset(p + len, 0, CMP_PADDING);
	return p;
}

static int
cmp_load(const char *path, struct cmp_doc *doc)
{
	FILE *f = fopen(path, "rb");
	const char *slash = strrchr(path, '/');
	long size;

	if (!f)
		return -1;
	if (fseek(f, 0, SEEK_END) || (size = ftell(f)) < 0 ||
	    fseek(f, 0, SEEK_SET)) {
		fclose(f);
		return -1;
	}
	doc->bytes = (unsigned char *)malloc((size_t)size + CMP_PADDING);
	if (!doc->bytes ||
	    fread(doc->bytes, 1, (size_t)size, f) != (size_t)size) {
		fclose(f);
		free(doc->bytes);
		return -1;
	}
	fclose(f);
	memset(doc->bytes + size, 0, CMP_PADDING);
	doc->len = (size_t)size;
	doc->name = slash ? slash + 1 : path;
	return 0;
}

/*
 * Nanoseconds a call, the best of cmp_rounds rounds of about cmp_secs each.
 * The best and not the mean: what is in the way of a measurement only ever
 * adds to it, so the smallest is the one with the least of that in it.
 */
static double
cmp_time(const struct contestant *c, const struct cmp_doc *doc, uint64_t *sum)
{
	volatile uint64_t sink = 0;
	unsigned long n = 1, i;
	double t0, dt, best = 0;

	/* how many calls fill a round */
	for (;;) {
		t0 = cmp_now();
		for (i = 0; i < n; i++)
			sink ^= c->run(cmp_opaque(doc->bytes), doc->len);
		dt = cmp_now() - t0;
		if (dt >= cmp_secs / 8 || n >= (1ul << 30))
			break;
		n *= 2;
	}
	n = (unsigned long)((double)n * cmp_secs / (dt > 0 ? dt : 1e-9)) + 1;

	for (unsigned int r = 0; r < cmp_rounds; r++) {
		t0 = cmp_now();
		for (i = 0; i < n; i++)
			sink ^= c->run(cmp_opaque(doc->bytes), doc->len);
		dt = (cmp_now() - t0) / (double)n;
		if (!r || dt < best)
			best = dt;
	}
	*sum = c->run(doc->bytes, doc->len);
	(void)sink;
	return best * 1e9;
}

static int
cmp_wanted(const struct contestant *c, const struct cmp_doc *doc)
{
	char line[256];

	if (!cmp_num_only)
		return 1;
	snprintf(line, sizeof(line), "%s %s %s %s", doc->name, c->task,
	         c->lib, c->how);
	for (unsigned int i = 0; i < cmp_num_only; i++)
		if (!strstr(line, cmp_only[i]))
			return 0;
	return 1;
}

/*
 * One task over one document: every contestant that answers it, timed and
 * held to the answer of the first that is neither partial nor refused. The
 * last column is against this tree's own line, the first one flagged
 * CMP_OURS: under 1 is faster than it.
 */
static void
cmp_task(const char *task, const struct cmp_doc *doc,
         const struct contestants *const *sets, unsigned int nsets)
{
	double ours = 0;
	uint64_t want = 0;
	int have = 0, any = 0;

	for (unsigned int s = 0; s < nsets; s++) {
		for (unsigned int i = 0; i < sets[s]->count; i++) {
			const struct contestant *c = &sets[s]->all[i];
			const char *note = "";
			uint64_t sum;
			double ns;

			if (strcmp(c->task, task) || !cmp_wanted(c, doc))
				continue;
			/* a task that is not about this document is not run */
			sum = c->run(doc->bytes, doc->len);
			/* the first to try says it is not: so will the rest */
			if (!sum && !any)
				return;
			if (!any++)
				printf("\n  %-7s %-15s %-34s %10s %8s %7s\n",
				       task, "library", "how", "ns", "MB/s",
				       "x ours");
			ns = cmp_time(c, doc, &sum);
			if (c->flags & CMP_PART) {
				note = "  part of the task";
			} else if (!have) {
				want = sum;
				have = 1;
			} else if (sum != want) {
				note = "  DIFFERENT ANSWER";
				cmp_failed++;
			}
			if ((c->flags & CMP_OURS) && ours == 0)
				ours = ns;
			printf("  %-7s %-15s %-34s %10.1f %8.0f ", "", c->lib,
			       c->how, ns, (double)doc->len * 1e3 / ns);
			if (ours > 0)
				printf("%7.2f", ns / ours);
			else
				printf("%7s", "");
			printf("%s%s\n",
			       c->flags & CMP_PADDED ? "  padded" : "", note);
		}
	}
}

/* -t seconds, -r rounds; anything else is a file, or a word to select by */
static int
cmp_options(int argc, char **argv, const char **files, unsigned int max)
{
	unsigned int nfiles = 0;

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "-t") && i + 1 < argc) {
			cmp_secs = atof(argv[++i]);
		} else if (!strcmp(argv[i], "-r") && i + 1 < argc) {
			cmp_rounds = (unsigned int)atoi(argv[++i]);
		} else if (!strcmp(argv[i], "-o") && i + 1 < argc) {
			if (cmp_num_only < 16)
				cmp_only[cmp_num_only++] = argv[++i];
		} else if (argv[i][0] == '-') {
			return -1;
		} else if (nfiles < max) {
			files[nfiles++] = argv[i];
		}
	}
	if (cmp_secs <= 0 || !cmp_rounds)
		return -1;
	return (int)nfiles;
}

#endif /* CMP_MAIN */

#endif
