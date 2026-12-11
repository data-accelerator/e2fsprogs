/*
 * Path resolution regression: verbatim symlink text, repeated separators,
 * directory constraints and the HTree dot entries.
 * SPDX-License-Identifier: LGPL-2.0-only
 */
#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "ext2fs.h"

#define CHECK(call) do { \
	err = (call); \
	if (err) { \
		fprintf(stderr, "%s: %ld\n", #call, (long)err); \
		failed = 1; \
		goto out; \
	} \
} while (0)

struct path_case {
	const char *path;
	ext2_ino_t inode;
	errcode_t error;
};

static int check_open_mode(const char *image, int flags, int indexed)
{
	ext2_filsys fs = NULL;
	struct ext2_inode inode;
	ext2_ino_t ino;
	errcode_t err, close_err;
	int failed = 0;

	err = ext2fs_open(image, flags | EXT2_FLAG_64BITS, 0, 0,
			  unix_io_manager, &fs);
	if (err) {
		fprintf(stderr, "open (flags=%d): %ld\n", flags, (long)err);
		return 1;
	}
	if (indexed >= 0) {
		err = ext2fs_lookup(fs, EXT2_ROOT_INO, "lost+found", 10,
				    NULL, &ino);
		if (!err)
			err = ext2fs_read_inode(fs, ino, &inode);
		if (err || !!(inode.i_flags & EXT2_INDEX_FL) != indexed) {
			fprintf(stderr, "lost+found (flags=%d): error=%ld; expected indexed=%d\n",
				flags, (long)err, indexed);
			failed = 1;
		}
	}
	close_err = ext2fs_close_free(&fs);
	if (close_err) {
		fprintf(stderr, "close (flags=%d): %ld\n", flags, (long)close_err);
		failed = 1;
	}
	return failed;
}

static int check_path(ext2_filsys fs, const char *path, int follow,
		      ext2_ino_t expected, errcode_t error)
{
	ext2_ino_t ino = 0;
	errcode_t err;

	if (follow)
		err = ext2fs_namei_follow(fs, EXT2_ROOT_INO, EXT2_ROOT_INO,
					 path, &ino);
	else
		err = ext2fs_namei(fs, EXT2_ROOT_INO, EXT2_ROOT_INO, path, &ino);
	if (err != error || (!err && ino != expected)) {
		fprintf(stderr, "%s (follow=%d): error=%ld inode=%u; expected %ld/%u\n",
			path, follow, (long)err, ino, (long)error, expected);
		return 1;
	}
	return 0;
}

int main(void)
{
	char image[] = "tst_namei.XXXXXX";
	char name[32], long_target[256];
	struct ext2_super_block param = {0};
	struct ext2_inode inode = {0};
	ext2_filsys fs = NULL;
	ext2_ino_t dir, sub, file, ino, links[32];
	errcode_t err;
	int fd, i, indexed, failed = 0;
	size_t j;

	fd = mkstemp(image);
	if (fd < 0)
		return 1;
	if (ftruncate(fd, 8 * 1024 * 1024)) {
		close(fd);
		unlink(image);
		return 1;
	}
	close(fd);
	ext2fs_blocks_count_set(&param, 8192);
	param.s_inodes_count = 128;
	param.s_feature_compat = EXT2_FEATURE_COMPAT_DIR_INDEX;
	param.s_feature_incompat = EXT2_FEATURE_INCOMPAT_FILETYPE;
	CHECK(ext2fs_initialize(image, EXT2_FLAG_64BITS, &param,
				unix_io_manager, &fs));
	CHECK(ext2fs_allocate_tables(fs));
	for (i = 1; i < EXT2_FIRST_INO(fs->super); ++i)
		ext2fs_inode_alloc_stats2(fs, i, 1, 0);
	CHECK(ext2fs_mkdir(fs, EXT2_ROOT_INO, EXT2_ROOT_INO, NULL));
	CHECK(ext2fs_mkdir(fs, EXT2_ROOT_INO, 0, "d"));
	CHECK(ext2fs_lookup(fs, EXT2_ROOT_INO, "d", 1, NULL, &dir));
	CHECK(ext2fs_mkdir(fs, dir, 0, "sub"));
	CHECK(ext2fs_lookup(fs, dir, "sub", 3, NULL, &sub));
	CHECK(ext2fs_new_inode(fs, dir, LINUX_S_IFREG | 0644, NULL, &file));
	inode.i_mode = LINUX_S_IFREG | 0644;
	inode.i_links_count = 1;
	CHECK(ext2fs_write_new_inode(fs, file, &inode));
	ext2fs_inode_alloc_stats2(fs, file, 1, 0);
	CHECK(ext2fs_link(fs, dir, "f", file, EXT2_FT_REG_FILE));
	CHECK(ext2fs_symlink(fs, EXT2_ROOT_INO, 0, "foo", "d/sub"));
	CHECK(ext2fs_symlink(fs, EXT2_ROOT_INO, 0, "loop", "./loop"));
	memset(long_target, 0, sizeof(long_target));
	for (i = 0; i < 60; ++i)
		strcat(long_target, "./");
	strcat(long_target, "d//f");
	struct path_case cases[] = {
		{"./d/f", file, 0}, {"d//f", file, 0},
		{"///d///f", file, 0}, {"foo/../f", file, 0},
		{"d/./f", file, 0}, {"d/sub/../f", file, 0},
		{"d/.", dir, 0}, {"d/..", EXT2_ROOT_INO, 0},
		{"./d//sub/../", dir, 0}, {"d/sub/", sub, 0},
		{"////", EXT2_ROOT_INO, 0}, {"/../../d/f", file, 0},
		{long_target, file, 0},
		{"missing/../d/f", 0, EXT2_ET_FILE_NOT_FOUND},
		{"./missing//target/", 0, EXT2_ET_FILE_NOT_FOUND},
		{"d/f/", 0, EXT2_ET_NO_DIRECTORY},
		{"d/f//", 0, EXT2_ET_NO_DIRECTORY},
		{"d/f/.", 0, EXT2_ET_NO_DIRECTORY},
		{"d/f/../f", 0, EXT2_ET_NO_DIRECTORY},
		{"loop", 0, EXT2_ET_SYMLINK_LOOP},
	};
	for (j = 0; j < sizeof(cases) / sizeof(cases[0]); ++j) {
		snprintf(name, sizeof(name), "link%zu", j);
		CHECK(ext2fs_symlink(fs, EXT2_ROOT_INO, 0, name, cases[j].path));
		CHECK(ext2fs_lookup(fs, EXT2_ROOT_INO, name, strlen(name), NULL, &links[j]));
	}
	for (indexed = 0; indexed < 2; ++indexed) {
		if (indexed) {
			CHECK(ext2fs_expand_dir(fs, EXT2_ROOT_INO));
			CHECK(ext2fs_expand_dir(fs, dir));
			CHECK(ext2fs_read_inode(fs, dir, &inode));
			if (!(inode.i_flags & EXT2_INDEX_FL)) {
				failed = 1;
				goto out;
			}
		}
		for (j = 0; j < sizeof(cases) / sizeof(cases[0]); ++j) {
			failed |= check_path(fs, cases[j].path, 1, cases[j].inode, cases[j].error);
			snprintf(name, sizeof(name), "link%zu", j);
			failed |= check_path(fs, name, 0, links[j], 0);
			failed |= check_path(fs, name, 1, cases[j].inode, cases[j].error);
		}
		err = ext2fs_lookup(fs, dir, ".", 1, NULL, &ino);
		if (err || ino != dir)
			failed = 1;
		err = ext2fs_lookup(fs, dir, "..", 2, NULL, &ino);
		if (err || ino != EXT2_ROOT_INO)
			failed = 1;
		/* A trailing '/' needs a directory even through the nofollow entry. */
		failed |= check_path(fs, "foo/", 0, sub, 0);
		printf("namei %s: %s\n", indexed ? "indexed" : "linear", failed ? "FAIL" : "OK");
	}
	CHECK(ext2fs_close_free(&fs));
	/* Read-only opens must not require or modify lost+found. */
	failed |= check_open_mode(image, 0, -1);
	CHECK(ext2fs_open2(image, NULL, EXT2_FLAG_RW | EXT2_FLAG_64BITS,
			   0, 0, unix_io_manager, &fs));
	CHECK(ext2fs_read_bitmaps(fs));
	CHECK(ext2fs_mkdir(fs, EXT2_ROOT_INO, 0, "lost+found"));
	CHECK(ext2fs_lookup(fs, EXT2_ROOT_INO, "lost+found", 10, NULL, &dir));
	CHECK(ext2fs_expand_dir(fs, dir));
	CHECK(ext2fs_read_inode(fs, dir, &inode));
	if (!(inode.i_flags & EXT2_INDEX_FL)) {
		fprintf(stderr, "lost+found fixture is not indexed\n");
		failed = 1;
		goto out;
	}
	CHECK(ext2fs_close_free(&fs));
	failed |= check_open_mode(image, 0, 1);
	failed |= check_open_mode(image, EXT2_FLAG_RW, 0);
	/* The read-write fixup must persist across another read-only open. */
	failed |= check_open_mode(image, 0, 0);
	printf("open modes: %s\n", failed ? "FAIL" : "OK");
out:
	if (fs)
		ext2fs_close_free(&fs);
	unlink(image);
	return failed;
}
