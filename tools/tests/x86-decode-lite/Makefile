# SPDX-License-Identifier: GPL-2.0-only
XEN_ROOT = $(CURDIR)/../../..
include $(XEN_ROOT)/tools/Rules.mk

TARGET :=

# Clang IAS doesn't like the convenience macros we use
$(call cc-option-add,CFLAGS,CC,-no-integrated-as)

# Binutils around 2.30 have mutually exclusive expectations of instruction
# suffix validities compared to later versions.
ifeq ($(shell echo 'asm(".code64;sysexitl");' | $(CC) -x c -c -o /dev/null 2>/dev/null - && echo y),y)
TARGET += test-x86-decode-lite
endif

.PHONY: all
all: $(TARGET)

.PHONY: run
run: $(TARGET)
	$(if $(TARGET),./$(TARGET))

.PHONY: clean
clean:
	$(RM) -- *.o $(TARGET) $(DEPS_RM)

.PHONY: distclean
distclean: clean
	$(RM) -- *~

.PHONY: install
install: all
	$(INSTALL_DIR) $(DESTDIR)$(LIBEXEC)/tests
	$(if $(TARGET),$(INSTALL_PROG) $(TARGET) $(DESTDIR)$(LIBEXEC)/tests)

.PHONY: uninstall
uninstall:
	$(RM) -- $(addprefix $(DESTDIR)$(LIBEXEC)/tests/,$(TARGET))

vpath decode-lite.c $(XEN_ROOT)/xen/arch/x86/x86_emulate

CFLAGS += $(CFLAGS_xeninclude) -I. -I$(XEN_ROOT)/xen/arch/x86
CFLAGS += $(APPEND_CFLAGS)


LDFLAGS += $(APPEND_LDFLAGS)

%.o: Makefile

$(TARGET): main.o insns.o decode-lite.o
	$(CC) -o $@ $^ $(LDFLAGS)

-include $(DEPS_INCLUDE)
