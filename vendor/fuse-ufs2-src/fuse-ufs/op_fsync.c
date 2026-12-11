/**
 * Copyright (c) 2013 Manish Katiyar <mkatiyar@gmail.com>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program (in the main directory of the fuse-ufs
 * distribution in the file COPYING); if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

#include "fuse-ufs.h"

int op_fsync (const char *path, int datasync, struct fuse_file_info *fi)
{
	int rc;
	uufsd_t *ufs = current_ufs();
	struct fs *fs = &ufs->d_fs;

	RETURN_IF_RDONLY(ufs);

	debugf("enter");
	debugf("path = %s (%p)", path, fi);

	if (fi && fi->fh) {
		rc = ufs_file_flush(UFS_FILE(fi->fh));
		if (rc) {
			return rc < 0 ? rc : -EIO;
		}
	}

	if (fs->fs_fmod && fs->fs_csp) {
		int i;
		for (i = 0; i < fs->fs_cssize; i += fs->fs_bsize) {
			int sz = (fs->fs_cssize - i < fs->fs_bsize) ? (fs->fs_cssize - i) : fs->fs_bsize;
			(void)blkwrite(ufs,
				       fsbtodb(fs, fs->fs_csaddr + numfrags(fs, i)),
				       (char *)fs->fs_csp + i,
				       (size_t)sz);
		}
	}

	rc = sbwrite(ufs, 0);
	if (rc) {
		return -EIO;
	}
	fsync(ufs->d_fd);

	debugf("leave");
	return 0;
}
