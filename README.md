<p align="center"><img src="data/ramazza.svg" width="150" alt="ramazza logo: a broom sweeping a disk"></p>
<h1 align="center">ramazza</h1>
<p align="center"><b>Sweep your disk. Keep what matters.</b><br>
Fast disk usage and junk file analyzer for Linux, for the terminal and the desktop. Written in C.</p>

![Overview page](docs/overview.png)

*Ramazza* is Italian for a big broom.

- **Fast**: scans 1.3 million files in about 2 seconds with a warm cache (`du` took 7 on the same laptop).
- **Careful**: every item has a risk level and a plain explanation. Nothing is deleted unless you pick it, see the
  commands and say yes.
- **Small**: two binaries of about 100 KB each. The command line tool needs only libc.

## Install

Debian, Ubuntu, Mint:

    sudo apt install gcc make pkg-config libgtk-3-dev

Fedora: `sudo dnf install gcc make gtk3-devel`. Arch: `sudo pacman -S gcc make pkgconf gtk3`.

    git clone https://github.com/gc10code/ramazza
    cd ramazza
    make install                            # into ~/.local, no root needed

For everyone on the machine: `make && sudo make install PREFIX=/usr/local`. Terminal only: `make cli`.

## Command line

    ramazza                      # system, memory, disks
    ramazza scan ~               # where space goes
    ramazza big ~ --older 365    # biggest files untouched for a year
    ramazza dupes ~/Documents    # identical files
    ramazza junk                 # junk files, with the commands to remove them
    ramazza junk -o cleanup.sh   # the same as a script, only safe items enabled
    ramazza clean                # pick items from a list and clean them
    ramazza gui

`info`, `scan`, `big`, `dupes` and `junk` accept `--json`. Use `sudo ramazza scan /` to include protected folders.
See `man ramazza` for all options.

## Desktop

| | |
|---|---|
| ![Cleanup page](docs/cleanup.png) | ![Explore page](docs/explore.png) |
| ![Statistics page](docs/stats.png) | ![Light theme](docs/explore-light.png) |

In **Explore**, area is size and color is age: big tiles in the "older" color are the first ones to look at.

## What it finds

App and browser caches, thumbnails, trash, npm, pip, Cargo, Go, Gradle, Maven and conda caches, `node_modules`, build folders
and virtual environments, old installers, archived logs, crash reports, the systemd journal, orphaned packages, disabled snap
revisions, unused Flatpak runtimes, and unused Docker images, containers, volumes and build cache.

| Risk | Meaning |
|---|---|
| Safe | Rebuilt or downloaded again automatically |
| Caution | Costs time or bandwidth to restore, or permanently removes things already discarded |
| Review | May hold your data or belong to an active project |

## How it works

- `src/scan.c` reads folders in parallel with `getdents64` and `statx`, one work-stealing queue per thread. Only folders and
  files of 1 MiB or more stay in memory.
- `src/junk.c` holds the cleanup rules. Adding one often takes a single line in `HOME_RULES`.
- `src/dupes.c` compares size, then a hash of head and tail, then a full hash. Generated commands check again with `cmp`.
- `src/cli.c` and `src/gui.c` are the two interfaces.

Sizes are actual disk usage, like `du`. Other mounted disks are skipped unless you ask for them. Hard-linked files are counted
once and never promised as reclaimable space.

`make test` runs the core tests under ASan, UBSan and TSan; `make test-gui` drives the real interface offscreen.

## License

[GPL-3.0-or-later](LICENSE). Use it, study it, share it and change it freely. If you distribute a modified version, it must stay
under the same license, with its source code.
