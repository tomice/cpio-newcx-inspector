import stat
import unittest

import newcx_inspect as newcx


def pad4(data: bytes) -> bytes:
    return data + b"\0" * ((-len(data)) % 4)


def make_xattr(name: str, value: bytes) -> bytes:
    body = name.encode() + b"\0" + value
    size = 8 + len(body)

    return f"{size:08x}".encode() + body


def make_entry(
    name: str,
    contents: bytes = b"",
    *,
    ino: int = 1,
    mode: int = stat.S_IFREG | 0o644,
    nlink: int = 1,
    xattrs: bytes = b"",
) -> bytes:
    raw_name = name.encode() + b"\0"

    fields = [
        f"{ino:08x}",
        f"{mode:08x}",
        f"{0:08x}",  # uid
        f"{0:08x}",  # gid
        f"{nlink:08x}",
        f"{0:016x}",  # mtime seconds
        f"{0:08x}",  # mtime nanoseconds
        f"{len(contents):016x}",
        f"{0:08x}",  # dev major
        f"{0:08x}",  # dev minor
        f"{0:08x}",  # rdev major
        f"{0:08x}",  # rdev minor
        f"{len(raw_name):08x}",
        f"{len(xattrs):08x}",
    ]

    header = newcx.MAGIC + "".join(fields).encode()

    assert len(header) == newcx.HEADER_SIZE

    entry = pad4(header + raw_name)
    entry = pad4(entry + xattrs)

    return pad4(entry + contents)


def make_archive(*entries: bytes) -> bytes:
    trailer = make_entry("TRAILER!!!")

    return b"".join(entries) + trailer


class NewcxInspectorTests(unittest.TestCase):
    def test_align4(self):
        self.assertEqual(newcx.align4(0), 0)
        self.assertEqual(newcx.align4(1), 4)
        self.assertEqual(newcx.align4(4), 4)
        self.assertEqual(newcx.align4(5), 8)

    def test_parse_hex(self):
        self.assertEqual(newcx.parse_hex(b"0000002a"), 42)

        with self.assertRaises(newcx.ArchiveError):
            newcx.parse_hex(b"not-hex!")

    def test_iter_entries_parses_file_and_skips_trailer(self):
        archive = make_archive(make_entry("etc/hello.txt", b"hello\n"))

        entries = list(newcx.iter_entries(archive))

        self.assertEqual(len(entries), 1)

        entry = entries[0]

        self.assertEqual(entry.name, "etc/hello.txt")
        self.assertEqual(entry.filesize, 6)
        self.assertTrue(stat.S_ISREG(entry.mode))

        data = archive[entry.data_offset : entry.data_offset + entry.filesize]

        self.assertEqual(data, b"hello\n")

    def test_find_entry_normalizes_common_path_spellings(self):
        archive = make_archive(make_entry("etc/hello.txt", b"hello"))

        self.assertEqual(
            newcx.find_entry(
                archive,
                "/etc/hello.txt",
            ).name,
            "etc/hello.txt",
        )

        self.assertEqual(
            newcx.find_entry(
                archive,
                "./etc/hello.txt",
            ).name,
            "etc/hello.txt",
        )

    def test_iter_xattrs(self):
        xattrs = make_xattr(
            "user.test",
            b"value",
        )

        archive = make_archive(
            make_entry(
                "file",
                b"data",
                xattrs=xattrs,
            )
        )

        entry = newcx.find_entry(
            archive,
            "file",
        )

        self.assertEqual(
            list(newcx.iter_xattrs(archive, entry)),
            [
                ("user.test", b"value"),
            ],
        )

    def test_data_entry_resolves_zero_length_hard_link(self):
        archive = make_archive(
            make_entry(
                "link",
                ino=42,
                nlink=2,
            ),
            make_entry(
                "target",
                b"contents",
                ino=42,
                nlink=2,
            ),
        )

        link = newcx.find_entry(
            archive,
            "link",
        )

        resolved = newcx.data_entry(
            archive,
            link,
        )

        self.assertEqual(
            resolved.name,
            "target",
        )

        data = archive[resolved.data_offset : resolved.data_offset + resolved.filesize]

        self.assertEqual(
            data,
            b"contents",
        )

    def test_bad_magic_is_rejected(self):
        archive = bytearray(make_archive(make_entry("file", b"data")))

        archive[:6] = b"070701"

        with self.assertRaisesRegex(
            newcx.ArchiveError,
            "expected 070703",
        ):
            list(newcx.iter_entries(bytes(archive)))

    def test_truncated_header_is_rejected(self):
        with self.assertRaisesRegex(
            newcx.ArchiveError,
            "truncated newcx header",
        ):
            newcx.parse_entry(
                newcx.MAGIC,
                0,
                0,
            )


if __name__ == "__main__":
    unittest.main()
