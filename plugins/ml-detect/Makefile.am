pkglib_LTLIBRARIES = ml-detect.la

ml_detect_la_LDFLAGS = -module -avoid-version -shared
ml_detect_la_LIBADD = -ljansson -lm

# Only required to find these headers when building plugins from the
# source directory.
ml_detect_la_CFLAGS = -I../../rust/gen -I../../rust/dist

ml_detect_la_SOURCES = ml-detect.c ml-behav.c ml_model.c

noinst_HEADERS = ml_model.h ml-behav.h

EXTRA_DIST = README.md onnx2c.py model-card.json ml-detect.rules

install-exec-hook:
	cd $(DESTDIR)$(pkglibdir) && $(RM) $(pkglib_LTLIBRARIES)
