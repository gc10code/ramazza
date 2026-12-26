# make            CLI and GUI          make cli       CLI only (needs nothing but libc)
# make test       core tests           make test-gui  interface tests (needs a display, or xvfb-run)
# make install    into ~/.local        make install PREFIX=/usr/local   for everyone
CC      ?= gcc
PREFIX  ?= $(HOME)/.local
# Objects live outside the source tree, which may sit on a slow or odd filesystem.
BUILD   ?= $(or $(XDG_CACHE_HOME),$(HOME)/.cache)/ramazza-build
CFLAGS  ?= -O2 -flto=auto
WARN     = -std=gnu11 -Wall -Wextra -Wshadow -pthread
GTK_C    = $(shell pkg-config --cflags gtk+-3.0)
GTK_L    = $(shell pkg-config --libs gtk+-3.0)
CORE     = util sys scan junk dupes
OBJ      = $(CORE:%=$(BUILD)/%.o)
SRC      = $(CORE:%=src/%.c)
DEST     = $(DESTDIR)$(PREFIX)
SAN      = -g -O1 $(WARN) -fsanitize=address,undefined -fno-sanitize-recover

all: cli gui
cli: ramazza
gui: ramazza-gui

ramazza: $(OBJ) $(BUILD)/cli.o
	$(CC) $(CFLAGS) $(WARN) $(LDFLAGS) -s -o $@ $^
ramazza-gui: $(OBJ) $(BUILD)/gui.o $(BUILD)/resources.o
	$(CC) $(CFLAGS) $(WARN) $(LDFLAGS) -s -o $@ $^ $(GTK_L)

$(BUILD)/gui.o $(BUILD)/resources.o: EXTRA = $(GTK_C)
$(BUILD)/%.o: src/%.c src/core.h Makefile | $(BUILD)
	$(CC) $(CFLAGS) $(WARN) $(EXTRA) -c -o $@ $<
$(BUILD)/resources.o: $(BUILD)/resources.c
	$(CC) $(CFLAGS) $(WARN) $(EXTRA) -c -o $@ $<
$(BUILD)/resources.c: data/ramazza.gresource.xml data/ramazza.svg data/ramazza.css | $(BUILD)
	glib-compile-resources --sourcedir=data --generate-source --target=$@ $<
$(BUILD):
	mkdir -p $@

test: | $(BUILD)
	$(CC) $(SAN) -o $(BUILD)/test-asan tests/test.c $(SRC)
	$(BUILD)/test-asan
	$(CC) -g -O1 $(WARN) -fsanitize=thread -o $(BUILD)/test-tsan tests/test.c $(SRC)
	setarch -R $(BUILD)/test-tsan
$(BUILD)/gui-test: tests/gui_test.c src/gui.c $(SRC) $(BUILD)/resources.c
	$(CC) $(SAN) $(GTK_C) -o $@ tests/gui_test.c $(SRC) $(BUILD)/resources.c $(GTK_L)
test-gui: $(BUILD)/gui-test
	ASAN_OPTIONS=detect_leaks=0 $<

install: all
	install -Dm755 ramazza $(DEST)/bin/ramazza
	install -Dm755 ramazza-gui $(DEST)/bin/ramazza-gui
	install -Dm644 data/ramazza.desktop $(DEST)/share/applications/ramazza.desktop
	install -Dm644 data/ramazza.svg $(DEST)/share/icons/hicolor/scalable/apps/ramazza.svg
	install -Dm644 data/ramazza.1 $(DEST)/share/man/man1/ramazza.1
	install -Dm644 data/ramazza.bash $(DEST)/share/bash-completion/completions/ramazza
uninstall:
	rm -f $(DEST)/bin/ramazza $(DEST)/bin/ramazza-gui $(DEST)/share/applications/ramazza.desktop \
	  $(DEST)/share/icons/hicolor/scalable/apps/ramazza.svg $(DEST)/share/man/man1/ramazza.1 \
	  $(DEST)/share/bash-completion/completions/ramazza
clean:
	rm -rf $(BUILD) ramazza ramazza-gui
.PHONY: all cli gui test test-gui install uninstall clean
