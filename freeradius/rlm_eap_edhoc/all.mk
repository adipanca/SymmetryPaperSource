TARGETNAME	:= rlm_eap_edhoc

ifneq "$(TARGETNAME)" ""
TARGET		:= $(TARGETNAME).a
endif

SOURCES		:= $(TARGETNAME).c

# Shared EAP-EDHOC core, built first with "make -C edhoc" (see README.md).
# Default: the edhoc/ directory of this repository, two levels above the
# FreeRADIUS source tree (freeradius/freeradius-server).
EDHOC4_DIR	?= $(top_srcdir)/../../edhoc

SRC_CFLAGS	:= -I$(EDHOC4_DIR)
SRC_INCDIRS	:= ../../ ../../libeap/
TGT_LDLIBS	:= $(EDHOC4_DIR)/libedhoc4.a -lsodium -lmbedcrypto
TGT_PREREQS	:= libfreeradius-eap.a
