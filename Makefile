OPENSSL_PREFIX := $(shell brew --prefix openssl@3.6)
CPPFLAGS = -I$(OPENSSL_PREFIX)/include
CFLAGS   = -Wall -Werror -Wno-deprecated-declarations
LDFLAGS  = -L$(OPENSSL_PREFIX)/lib -lcrypto

all: .obj/dhe .obj/dhe_server

.obj/dhe: dhe.c
	@mkdir -p .obj
	$(CC) $(CPPFLAGS) $(CFLAGS) $< -o $@ $(LDFLAGS)

.obj/dhe_server: dhe_server.c
	@mkdir -p .obj
	$(CC) $(CPPFLAGS) $(CFLAGS) $< -o $@ $(LDFLAGS)

start_client: .obj/dhe
	.obj/dhe

start_server: .obj/dhe_server
	.obj/dhe_server

clean:
	rm -rf .obj
