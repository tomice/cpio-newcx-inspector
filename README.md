# cpio-newcx Inspector

A small, dependency-free Python utility for inspecting cpio newcx v3 archives
without extracting them. cpio-newcx-inspector parses the archive directly and
provides a handful of commands for inspecting files, metadata, extended
attributes, and raw contents. It was primarily written for inspecting initramfs
images.

## Requirements

* Python 3.10+
* A decompressed cpio newcx v3 archive

## How to Use

General usage is straight forward:

`python3 newcx_inspector.py COMMAND ARCHIVE [PATH] [COUNT]`

There are a handful of commands available for you to use:

```bash
./newcx_inspect ls initramfs.cpio-newcx # lists everything in the archive
./newcx_inspect ls initramfs.cpio-newcx etc # only lists what's in etc
./newcx_inspect stat initramfs.cpio-newcx /etc/foo # runs "stat" on /etc/foo
./newcx_inspect cat initramfs.cpio-newcx /etc/foo # runs "cat" on /etc/foo
./newcx_inspect xattrs initramfs.cpio-newcx /etc/foo # runs "xattrs" on /etc/foo
./newcx_inspect hex initramfs.cpio-newcx /init 256 # display hex val of a given file/folder
```

## Tests

This uses the builtin `unittest` framework. You can run them by doing:

`python3 -m unittest discover -s tests -v`

## Formatting

I auto-format all my Python code using [`black`](https://github.com/psf/black).

## License

MIT

## Author

Tom Ice
