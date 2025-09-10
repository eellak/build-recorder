# Copyright (C) 2023 Alexios Zavras
# Copyright (C) 2023 Fotios Valasiadis
# SPDX-License-Identifier: LGPL-2.1-or-later

bin_PROGRAMS = $(top_builddir)/build-recorder

__top_builddir__build_recorder_SOURCES = \
	hash.c \
	main.c \
	record.c \
	schema.c \
	tracer.c \
	$(EMPTY)

dist_noinst_HEADERS = *.h

EXTRA_DIST = schema.c

CLEANFILES = schema.c*

SCHEMA = ../doc/build-recorder-schema.ttl

dist_data_DATA = $(SCHEMA)

if HAVE_XXD_N
schema.c: $(SCHEMA)
	$(SED) '/^#/d' $^ | $(XXD) -i -n schema > $@.$$$$ && test -s $@.$$$$ && mv -f $@.$$$$ $@ || rm -f $@.$$$$
else !HAVE_XXD_N
if HAVE_XXD
schema.c: $(SCHEMA)
	$(SED) '/^#/d' $^ | $(XXD) -i > $@.$$$$ && test -s $@.$$$$ && { \
		{ \
		  echo 'unsigned char schema[] = {' ; cat $@.$$$$ ; echo '};' ; \
		  echo "unsigned int schema_len = `tr ' ' '\n' < $@.$$$$ | grep -c 0x`;" ; \
		} > $@ ; \
	} || { RES=$$? ; rm -f $@.$$$$ ; exit $$RES ; }
endif HAVE_XXD
endif !HAVE_XXD_N
