//
//  terminushelper: root-only filesystem helper for Terminus direct mode.
//
//  The Dopamine app cannot become root or unsandboxed on iOS 27 (the
//  credential zones are read-only), so launchd spawns this helper as uid 0
//  through the Terminus RemoteCall. It reads a KEY=VALUE config file from the
//  app container, prepares the jailbreak root, the /var/jb symlink, BaseBin and
//  the Procursus bootstrap, and writes a result file for the app.
//
//  Usage: terminushelper setup <config path>
//

#include <archive.h>
#include <archive_entry.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#define PREBOOT_PATH "/private/preboot"

// Same userspace layout the app uses for the APFS remount (DOBootstrapper.m).
struct hfs_mount_args {
	char *fspec;
	uid_t hfs_uid;
	gid_t hfs_gid;
	mode_t hfs_mask;
	uint32_t hfs_encoding;
	struct timezone hfs_timezone;
	int flags;
	int journal_tbuffer_size;
	int journal_flags;
	int journal_disable;
};

static FILE *gLog = NULL;

static void TLog(const char *format, ...)
{
	if (!gLog) return;
	va_list args;
	va_start(args, format);
	vfprintf(gLog, format, args);
	va_end(args);
	fputc('\n', gLog);
	fflush(gLog);
}

typedef struct {
	char docs[PATH_MAX];
	char rootName[64];
	char hash[160];
	char basebinTar[PATH_MAX];
	char bootstrapTar[PATH_MAX];
	char reportPath[PATH_MAX];
} TerminusHelperConfig;

static const char *kDefaultSources =
	"Types: deb\n"
	"URIs: https://repo.chariz.com/\n"
	"Suites: ./\n"
	"Components:\n"
	"\n"
	"Types: deb\n"
	"URIs: https://havoc.app/\n"
	"Suites: ./\n"
	"Components:\n"
	"\n"
	"Types: deb\n"
	"URIs: http://apt.thebigboss.org/repofiles/cydia/\n"
	"Suites: stable\n"
	"Components: main\n"
	"\n"
	"Types: deb\n"
	"URIs: https://ellekit.space/\n"
	"Suites: ./\n"
	"Components:\n";

static bool PathIsDirectory(const char *path)
{
	struct stat st;
	return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static bool PathExists(const char *path)
{
	struct stat st;
	return lstat(path, &st) == 0;
}

static int RemoveTree(const char *path)
{
	struct stat st;
	if (lstat(path, &st) != 0) {
		return errno == ENOENT ? 0 : -1;
	}
	if (S_ISDIR(st.st_mode)) {
		DIR *dir = opendir(path);
		if (!dir) return -1;
		struct dirent *entry;
		int result = 0;
		while ((entry = readdir(dir)) != NULL) {
			if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
			char child[PATH_MAX];
			if (snprintf(child, sizeof(child), "%s/%s", path, entry->d_name) >= (int)sizeof(child)) {
				result = -1;
				continue;
			}
			if (RemoveTree(child) != 0) {
				TLog("remove %s failed errno=%d", child, errno);
				result = -1;
			}
		}
		closedir(dir);
		if (rmdir(path) != 0) result = -1;
		return result;
	}
	return unlink(path);
}

static int MakeDirectories(const char *path, mode_t mode)
{
	char buffer[PATH_MAX];
	if (!path || !path[0] || strlen(path) + 1 > sizeof(buffer)) return -1;
	strlcpy(buffer, path, sizeof(buffer));
	size_t length = strlen(buffer);
	while (length > 1 && buffer[length - 1] == '/') buffer[--length] = 0;
	for (char *cursor = buffer + 1; *cursor; cursor++) {
		if (*cursor != '/') continue;
		*cursor = 0;
		if (mkdir(buffer, mode) != 0 && errno != EEXIST) return -1;
		*cursor = '/';
	}
	if (mkdir(buffer, mode) != 0 && errno != EEXIST) return -1;
	return PathIsDirectory(buffer) ? 0 : -1;
}

static void FixOwnerMode(const char *path, uid_t uid, gid_t gid, mode_t mode)
{
	struct stat st;
	if (lstat(path, &st) != 0) {
		TLog("fixstat %s failed errno=%d", path, errno);
		return;
	}
	if (st.st_uid != uid || st.st_gid != gid) {
		if (lchown(path, uid, gid) != 0) TLog("lchown %s errno=%d", path, errno);
	}
	if (!S_ISLNK(st.st_mode) && (st.st_mode & 07777) != mode) {
		if (chmod(path, mode) != 0) TLog("chmod %s errno=%d", path, errno);
	}
}

static void FixOwnerTree(const char *path, uid_t uid, gid_t gid)
{
	struct stat st;
	if (lstat(path, &st) != 0) return;
	if (st.st_uid != uid || st.st_gid != gid) {
		if (lchown(path, uid, gid) != 0) TLog("lchown %s errno=%d", path, errno);
	}
	if (!S_ISDIR(st.st_mode)) return;
	DIR *dir = opendir(path);
	if (!dir) return;
	struct dirent *entry;
	while ((entry = readdir(dir)) != NULL) {
		if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
		char child[PATH_MAX];
		if (snprintf(child, sizeof(child), "%s/%s", path, entry->d_name) >= (int)sizeof(child)) continue;
		FixOwnerTree(child, uid, gid);
	}
	closedir(dir);
}

static int WriteFileText(const char *path, const char *text, mode_t mode)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
	if (fd < 0) return -1;
	size_t length = strlen(text);
	size_t written = 0;
	int result = 0;
	while (written < length) {
		ssize_t amount = write(fd, text + written, length - written);
		if (amount < 0 && errno == EINTR) continue;
		if (amount <= 0) {
			result = -1;
			break;
		}
		written += (size_t)amount;
	}
	fchmod(fd, mode);
	close(fd);
	return result;
}

static int CopyArchiveData(struct archive *reader, struct archive *writer)
{
	for (;;) {
		const void *buffer = NULL;
		size_t size = 0;
		la_int64_t offset = 0;
		int r = archive_read_data_block(reader, &buffer, &size, &offset);
		if (r == ARCHIVE_EOF) return ARCHIVE_OK;
		if (r < ARCHIVE_OK) return r;
		r = archive_write_data_block(writer, buffer, size, offset);
		if (r < ARCHIVE_OK) return r;
	}
}

static int ExtractTar(const char *tarPath, const char *extractionPath)
{
	struct archive *reader = archive_read_new();
	struct archive *writer = archive_write_disk_new();
	struct archive_entry *entry = NULL;
	if (!reader || !writer) {
		TLog("archive alloc failed");
		if (reader) archive_read_free(reader);
		if (writer) archive_write_free(writer);
		return -1;
	}
	archive_read_support_format_all(reader);
	archive_read_support_filter_all(reader);
	int flags = ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_PERM | ARCHIVE_EXTRACT_ACL |
	            ARCHIVE_EXTRACT_FFLAGS | ARCHIVE_EXTRACT_OWNER;
	archive_write_disk_set_options(writer, flags);
	archive_write_disk_set_standard_lookup(writer);

	int r = archive_read_open_filename(reader, tarPath, 10240);
	if (r != ARCHIVE_OK) {
		TLog("open tar %s failed: %s", tarPath, archive_error_string(reader) ?: "?");
		archive_read_free(reader);
		archive_write_free(writer);
		return -1;
	}
	int result = 0;
	int entries = 0;
	for (;;) {
		r = archive_read_next_header(reader, &entry);
		if (r == ARCHIVE_EOF) break;
		if (r < ARCHIVE_WARN) {
			TLog("tar header failed rc=%d: %s", r, archive_error_string(reader) ?: "?");
			result = -1;
			break;
		}
		const char *currentFile = archive_entry_pathname(entry);
		char outputPath[PATH_MAX];
		strlcpy(outputPath, extractionPath, sizeof(outputPath));
		strlcat(outputPath, "/", sizeof(outputPath));
		strlcat(outputPath, currentFile, sizeof(outputPath));
		archive_entry_set_pathname(entry, outputPath);

		r = archive_write_header(writer, entry);
		if (r < ARCHIVE_OK) {
			TLog("tar write header %s rc=%d: %s", outputPath, r, archive_error_string(writer) ?: "?");
			if (r < ARCHIVE_WARN) {
				result = -1;
				break;
			}
		} else if (archive_entry_size(entry) > 0) {
			r = CopyArchiveData(reader, writer);
			if (r < ARCHIVE_WARN) {
				TLog("tar data %s rc=%d: %s", outputPath, r, archive_error_string(reader) ?: "?");
				result = -1;
				break;
			}
		}
		r = archive_write_finish_entry(writer);
		if (r < ARCHIVE_WARN) {
			TLog("tar finish %s rc=%d: %s", outputPath, r, archive_error_string(writer) ?: "?");
			result = -1;
			break;
		}
		entries++;
	}
	archive_read_close(reader);
	archive_read_free(reader);
	archive_write_close(writer);
	archive_write_free(writer);
	TLog("extract %s -> %s result=%d entries=%d", tarPath, extractionPath, result, entries);
	return result;
}

static bool ReadLineFile(const char *path, char *out, size_t outSize)
{
	FILE *file = fopen(path, "r");
	if (!file) return false;
	bool ok = fgets(out, (int)outSize, file) != NULL;
	fclose(file);
	if (!ok) return false;
	size_t length = strlen(out);
	while (length && (out[length - 1] == '\n' || out[length - 1] == '\r' ||
	                  out[length - 1] == ' ' || out[length - 1] == '\t')) {
		out[--length] = 0;
	}
	return length > 0;
}

static bool ReadConfig(const char *path, TerminusHelperConfig *config)
{
	memset(config, 0, sizeof(*config));
	FILE *file = fopen(path, "r");
	if (!file) {
		TLog("open config %s failed errno=%d", path, errno);
		return false;
	}
	char line[PATH_MAX + 256];
	while (fgets(line, sizeof(line), file)) {
		size_t length = strlen(line);
		while (length && (line[length - 1] == '\n' || line[length - 1] == '\r')) line[--length] = 0;
		char *equals = strchr(line, '=');
		if (!equals) continue;
		*equals = 0;
		const char *key = line;
		const char *value = equals + 1;
		if (!strcmp(key, "DOCS")) strlcpy(config->docs, value, sizeof(config->docs));
		else if (!strcmp(key, "ROOTNAME")) strlcpy(config->rootName, value, sizeof(config->rootName));
		else if (!strcmp(key, "HASH")) strlcpy(config->hash, value, sizeof(config->hash));
		else if (!strcmp(key, "BASEBIN_TAR")) strlcpy(config->basebinTar, value, sizeof(config->basebinTar));
		else if (!strcmp(key, "BOOTSTRAP_TAR")) strlcpy(config->bootstrapTar, value, sizeof(config->bootstrapTar));
		else if (!strcmp(key, "REPORT_PATH")) strlcpy(config->reportPath, value, sizeof(config->reportPath));
	}
	fclose(file);
	return config->docs[0] && config->rootName[0];
}

static void WriteResult(const TerminusHelperConfig *config, int status, const char *hash,
                        const char *root, const char *message)
{
	char temporary[PATH_MAX];
	char finalPath[PATH_MAX];
	snprintf(temporary, sizeof(temporary), "%s/terminus-helper.result.tmp", config->docs);
	snprintf(finalPath, sizeof(finalPath), "%s/terminus-helper.result", config->docs);
	FILE *file = fopen(temporary, "w");
	if (!file) {
		TLog("open result failed errno=%d", errno);
		return;
	}
	fprintf(file, "STATUS=%d\n", status);
	if (hash && hash[0]) fprintf(file, "HASH=%s\n", hash);
	if (root && root[0]) fprintf(file, "ROOT=%s\n", root);
	if (message && message[0]) fprintf(file, "MESSAGE=%s\n", message);
	fflush(file);
	fchmod(fileno(file), 0644);
	fclose(file);
	chown(temporary, 501, 501);
	rename(temporary, finalPath);
	chown(finalPath, 501, 501);
}

static bool PrebootPathForHash(const char *hash, char *out, size_t outSize)
{
	char candidate[PATH_MAX];
	snprintf(candidate, sizeof(candidate), PREBOOT_PATH "/%s", hash);
	if (!PathIsDirectory(candidate)) return false;
	strlcpy(out, candidate, outSize);
	return true;
}

static bool ResolvePrebootDirectory(const TerminusHelperConfig *config, char *outDir,
                                    size_t outDirSize, char *outHash, size_t outHashSize)
{
	char candidates[6][160];
	int candidateCount = 0;
	const char *sources[2] = { config->hash, NULL };
	char active[160] = {0};
	if (ReadLineFile(PREBOOT_PATH "/active", active, sizeof(active))) {
		sources[1] = active;
		TLog("preboot active file hash=%s", active);
	} else {
		TLog("preboot active file unreadable errno=%d", errno);
	}
	for (int sourceIndex = 0; sourceIndex < 2; sourceIndex++) {
		const char *source = sources[sourceIndex];
		if (!source || !source[0]) continue;
		for (int variant = 0; variant < 2; variant++) {
			char text[160];
			strlcpy(text, source, sizeof(text));
			for (char *p = text; *p; p++) {
				if (variant == 0 && *p >= 'a' && *p <= 'z') *p = (char)(*p - 'a' + 'A');
				if (variant == 1 && *p >= 'A' && *p <= 'Z') *p = (char)(*p - 'A' + 'a');
			}
			bool duplicate = false;
			for (int i = 0; i < candidateCount; i++) {
				if (!strcmp(candidates[i], text)) duplicate = true;
			}
			if (!duplicate && candidateCount < 6) strlcpy(candidates[candidateCount++], text, 160);
		}
	}
	for (int i = 0; i < candidateCount; i++) {
		char dir[PATH_MAX];
		if (PrebootPathForHash(candidates[i], dir, sizeof(dir))) {
			strlcpy(outDir, dir, outDirSize);
			strlcpy(outHash, candidates[i], outHashSize);
			return true;
		}
	}
	// Last resort: use the only hash-like directory in /private/preboot.
	DIR *preboot = opendir(PREBOOT_PATH);
	if (preboot) {
		struct dirent *entry;
		while ((entry = readdir(preboot)) != NULL) {
			const char *name = entry->d_name;
			if (strlen(name) < 32 || strlen(name) > 128) continue;
			bool hex = true;
			for (const char *p = name; *p; p++) {
				if (!((*p >= '0' && *p <= '9') || (*p >= 'A' && *p <= 'F') || (*p >= 'a' && *p <= 'f'))) {
					hex = false;
					break;
				}
			}
			if (!hex) continue;
			char dir[PATH_MAX];
			snprintf(dir, sizeof(dir), PREBOOT_PATH "/%s", name);
			if (PathIsDirectory(dir)) {
				strlcpy(outDir, dir, outDirSize);
				strlcpy(outHash, name, outHashSize);
				closedir(preboot);
				TLog("preboot directory found by scan: %s", dir);
				return true;
			}
		}
		closedir(preboot);
	}
	return false;
}

static int EnsurePrebootWritable(void)
{
	struct statfs stfs;
	if (statfs(PREBOOT_PATH, &stfs) != 0) {
		TLog("statfs preboot failed errno=%d", errno);
		return -1;
	}
	TLog("preboot flags=0x%x from=%s", stfs.f_flags, stfs.f_mntfromname);
	if (!(stfs.f_flags & MNT_RDONLY)) return 0;
	struct hfs_mount_args args;
	memset(&args, 0, sizeof(args));
	args.fspec = stfs.f_mntfromname;
	args.hfs_mask = 0;
	int r = mount("apfs", PREBOOT_PATH, MNT_UPDATE, &args);
	TLog("remount preboot writable r=%d errno=%d", r, errno);
	return r;
}

static void FixPrebootPathPermissions(const char *rootPath)
{
	char path[PATH_MAX];
	strlcpy(path, rootPath, sizeof(path));
	while (strlen(path) > 1) {
		FixOwnerMode(path, 0, 0, 0755);
		char *slash = strrchr(path, '/');
		if (!slash || slash == path) break;
		*slash = 0;
		if (!strcmp(path, PREBOOT_PATH)) {
			FixOwnerMode(path, 0, 0, 0755);
			break;
		}
	}
	FixOwnerMode("/private", 0, 0, 0755);
	FixOwnerMode(PREBOOT_PATH, 0, 0, 0755);
}

static bool FindExistingRoot(const char *prebootDir, char *outRoot, size_t outRootSize)
{
	DIR *dir = opendir(prebootDir);
	if (!dir) return false;
	struct dirent *entry;
	bool found = false;
	while ((entry = readdir(dir)) != NULL) {
		const char *name = entry->d_name;
		size_t length = strlen(name);
		bool dopamine2 = (length == 15 && !strncmp(name, "dopamine-", 9));
		bool legacy = (length == 9 && !strncmp(name, "jb-", 3));
		if (!dopamine2 && !legacy) continue;
		char candidate[PATH_MAX];
		snprintf(candidate, sizeof(candidate), "%s/%s/procursus", prebootDir, name);
		if (!PathIsDirectory(candidate)) continue;
		if (legacy) {
			char marker[PATH_MAX];
			snprintf(marker, sizeof(marker), "%s/.installed_dopamine", candidate);
			if (!PathExists(marker)) continue;
		}
		strlcpy(outRoot, candidate, outRootSize);
		found = true;
		break;
	}
	closedir(dir);
	return found;
}

static int UpdateVarJbSymlink(const char *rootPath)
{
	char target[PATH_MAX];
	snprintf(target, sizeof(target), "%s/", rootPath);
	struct stat st;
	if (lstat("/var/jb", &st) == 0) {
		if (S_ISLNK(st.st_mode) || S_ISREG(st.st_mode)) {
			if (unlink("/var/jb") != 0) {
				TLog("unlink /var/jb failed errno=%d", errno);
				return -1;
			}
		} else if (S_ISDIR(st.st_mode)) {
			if (RemoveTree("/var/jb") != 0) {
				TLog("remove /var/jb directory failed errno=%d", errno);
				return -1;
			}
		}
	}
	if (symlink(target, "/var/jb") != 0) {
		TLog("symlink /var/jb -> %s failed errno=%d", target, errno);
		return -1;
	}
	TLog("symlink /var/jb -> %s ok", target);
	return 0;
}

static int PatchBasebinDaemonPlists(const char *rootPath)
{
	char daemonsPath[PATH_MAX];
	snprintf(daemonsPath, sizeof(daemonsPath), "%s/basebin/LaunchDaemons", rootPath);
	DIR *dir = opendir(daemonsPath);
	if (!dir) {
		TLog("open %s failed errno=%d", daemonsPath, errno);
		return 0;
	}
	char replacement[PATH_MAX];
	snprintf(replacement, sizeof(replacement), "%s/", rootPath);
	struct dirent *entry;
	int patched = 0;
	while ((entry = readdir(dir)) != NULL) {
		const char *name = entry->d_name;
		if (!strstr(name, ".plist")) continue;
		char path[PATH_MAX];
		snprintf(path, sizeof(path), "%s/%s", daemonsPath, name);
		FILE *file = fopen(path, "rb");
		if (!file) continue;
		fseek(file, 0, SEEK_END);
		long size = ftell(file);
		fseek(file, 0, SEEK_SET);
		if (size <= 0 || size > 1024 * 1024) {
			fclose(file);
			continue;
		}
		char *data = malloc((size_t)size + 1);
		if (!data) {
			fclose(file);
			continue;
		}
		size_t got = fread(data, 1, (size_t)size, file);
		fclose(file);
		data[got] = 0;
		char *modified = NULL;
		size_t modifiedLength = 0;
		FILE *out = open_memstream(&modified, &modifiedLength);
		if (!out) {
			free(data);
			continue;
		}
		const char *needle = "@JBROOT@";
		size_t needleLength = strlen(needle);
		const char *cursor = data;
		bool changed = false;
		for (;;) {
			const char *hit = strstr(cursor, needle);
			if (!hit) {
				fputs(cursor, out);
				break;
			}
			fwrite(cursor, 1, (size_t)(hit - cursor), out);
			fputs(replacement, out);
			cursor = hit + needleLength;
			changed = true;
		}
		fclose(out);
		free(data);
		if (changed && modified) {
			if (WriteFileText(path, modified, 0644) != 0) {
				TLog("write %s failed errno=%d", path, errno);
			} else {
				patched++;
			}
		}
		free(modified);
	}
	closedir(dir);
	TLog("patched %d basebin plists in %s", patched, daemonsPath);
	return 0;
}

static int SetupTerminus(const TerminusHelperConfig *config)
{
	TLog("terminushelper start uid=%u euid=%u gid=%u", getuid(), geteuid(), getgid());

	EnsurePrebootWritable();

	char prebootDir[PATH_MAX] = {0};
	char resolvedHash[160] = {0};
	if (!ResolvePrebootDirectory(config, prebootDir, sizeof(prebootDir), resolvedHash, sizeof(resolvedHash))) {
		TLog("cannot resolve preboot directory (config hash=%s)", config->hash);
		WriteResult(config, 2, "", "", "cannot resolve /private/preboot hash directory");
		return 2;
	}
	TLog("preboot directory %s hash=%s", prebootDir, resolvedHash);

	char rootPath[PATH_MAX] = {0};
	char rootBase[PATH_MAX] = {0};
	bool existing = FindExistingRoot(prebootDir, rootPath, sizeof(rootPath));
	if (existing) {
		TLog("using existing root %s", rootPath);
		strlcpy(rootBase, rootPath, sizeof(rootBase));
		char *slash = strrchr(rootBase, '/');
		if (slash) *slash = 0;
	} else {
		snprintf(rootBase, sizeof(rootBase), "%s/%s", prebootDir, config->rootName);
		snprintf(rootPath, sizeof(rootPath), "%s/procursus", rootBase);
		if (MakeDirectories(rootPath, 0755) != 0) {
			TLog("mkdir %s failed errno=%d", rootPath, errno);
			WriteResult(config, 3, resolvedHash, "", "cannot create jailbreak root directory");
			return 3;
		}
		TLog("created root %s", rootPath);
	}

	FixPrebootPathPermissions(rootPath);

	if (UpdateVarJbSymlink(rootPath) != 0) {
		WriteResult(config, 4, resolvedHash, rootPath, "cannot update /var/jb symlink");
		return 4;
	}

	// BaseBin: always replaced with the bundled copy.
	char basebinPath[PATH_MAX];
	snprintf(basebinPath, sizeof(basebinPath), "%s/basebin", rootPath);
	if (RemoveTree(basebinPath) != 0 && PathExists(basebinPath)) {
		char orphan[PATH_MAX];
		snprintf(orphan, sizeof(orphan), "%s/orphaned-basebin-%d", prebootDir, getpid());
		if (rename(basebinPath, orphan) != 0) {
			TLog("cannot remove or move %s errno=%d", basebinPath, errno);
			WriteResult(config, 5, resolvedHash, rootPath, "cannot replace basebin directory");
			return 5;
		}
		TLog("moved old basebin to %s", orphan);
	}
	if (ExtractTar(config->basebinTar, rootPath) != 0) {
		WriteResult(config, 6, resolvedHash, rootPath, "cannot extract basebin.tar");
		return 6;
	}
	PatchBasebinDaemonPlists(rootPath);

	char terminusDir[PATH_MAX];
	snprintf(terminusDir, sizeof(terminusDir), "%s/basebin/terminus", rootPath);
	MakeDirectories(terminusDir, 0755);
	if (config->reportPath[0]) {
		char reportFile[PATH_MAX];
		char reportText[PATH_MAX + 1];
		snprintf(reportFile, sizeof(reportFile), "%s/report-path", terminusDir);
		snprintf(reportText, sizeof(reportText), "%s\n", config->reportPath);
		if (WriteFileText(reportFile, reportText, 0644) != 0) {
			TLog("write %s failed errno=%d", reportFile, errno);
		}
	}

	// Procursus bootstrap: only when it was never installed into this root.
	char installedMarker[PATH_MAX];
	snprintf(installedMarker, sizeof(installedMarker), "%s/.installed_dopamine", rootPath);
	if (!PathExists(installedMarker)) {
		TLog("bootstrap missing, extracting %s into /", config->bootstrapTar);
		DIR *rootDir = opendir(rootPath);
		if (rootDir) {
			struct dirent *entry;
			while ((entry = readdir(rootDir)) != NULL) {
				if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
				if (!strcmp(entry->d_name, "basebin")) continue;
				char child[PATH_MAX];
				snprintf(child, sizeof(child), "%s/%s", rootPath, entry->d_name);
				RemoveTree(child);
			}
			closedir(rootDir);
		}
		if (ExtractTar(config->bootstrapTar, "/") != 0) {
			WriteResult(config, 7, resolvedHash, rootPath, "cannot extract bootstrap tar");
			return 7;
		}
		if (WriteFileText(installedMarker, "", 0644) != 0) {
			TLog("write %s failed errno=%d", installedMarker, errno);
		}

		char sourcesDir[PATH_MAX];
		snprintf(sourcesDir, sizeof(sourcesDir), "%s/etc/apt/sources.list.d", rootPath);
		MakeDirectories(sourcesDir, 0755);
		char sourcesPath[PATH_MAX];
		snprintf(sourcesPath, sizeof(sourcesPath), "%s/default.sources", sourcesDir);
		WriteFileText(sourcesPath, kDefaultSources, 0644);

		char mobileLibrary[PATH_MAX];
		snprintf(mobileLibrary, sizeof(mobileLibrary), "%s/var/mobile/Library", rootPath);
		char mobilePath[PATH_MAX];
		snprintf(mobilePath, sizeof(mobilePath), "%s/var/mobile/Library/Preferences", rootPath);
		MakeDirectories(mobilePath, 0755);
		snprintf(mobilePath, sizeof(mobilePath), "%s/var/mobile/Library/SplashBoard", rootPath);
		MakeDirectories(mobilePath, 0755);
		snprintf(mobilePath, sizeof(mobilePath), "%s/var/mobile/Library/Application Support", rootPath);
		MakeDirectories(mobilePath, 0755);

		char varMobile[PATH_MAX];
		snprintf(varMobile, sizeof(varMobile), "%s/var/mobile", rootPath);
		struct stat varSt;
		if (lstat(varMobile, &varSt) == 0 && S_ISDIR(varSt.st_mode)) {
			FixOwnerTree(varMobile, 501, 501);
		}
		TLog("bootstrap installed");
	} else {
		TLog("bootstrap already installed (%s)", installedMarker);
	}

	WriteResult(config, 0, resolvedHash, rootPath, "");
	TLog("terminushelper done root=%s", rootPath);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc < 3 || strcmp(argv[1], "setup") != 0) {
		fprintf(stderr, "usage: terminushelper setup <config path>\n");
		return 64;
	}

	TerminusHelperConfig config;
	if (!ReadConfig(argv[2], &config)) {
		fprintf(stderr, "terminushelper: cannot read config %s\n", argv[2]);
		return 65;
	}

	char logPath[PATH_MAX];
	snprintf(logPath, sizeof(logPath), "%s/terminus-helper.log", config.docs);
	gLog = fopen(logPath, "w");
	if (gLog) {
		fchmod(fileno(gLog), 0644);
		chown(logPath, 501, 501);
	}

	int status = SetupTerminus(&config);

	if (gLog) {
		fclose(gLog);
		chown(logPath, 501, 501);
	}
	return status;
}
