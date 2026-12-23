OPENSSL_PREFIX := $(shell brew --prefix openssl@3.6)
CPPFLAGS = -I$(OPENSSL_PREFIX)/include
CFLAGS   = -Wall -Werror
LDFLAGS  = -L$(OPENSSL_PREFIX)/lib -lcrypto

all: .obj/dhe .obj/dhe_server

.obj/dhe: dhe.c dhe_read_pg_from_file.c dhe_my_receive.c dhe_send_all.c dhe_write_all.c dhe_print_hex.c dhe_generate_dh_keypair.c dhe_compute_dh_secret.c dhe_derive_aes_key.c
	@mkdir -p .obj
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ -o $@ $(LDFLAGS)

.obj/dhe_server: dhe_server.c dhe_read_pg_from_file.c dhe_my_receive.c dhe_send_all.c dhe_print_hex.c dhe_generate_dh_keypair.c dhe_compute_dh_secret.c dhe_derive_aes_key.c
	@mkdir -p .obj
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ -o $@ $(LDFLAGS)

start_client: .obj/dhe
	.obj/dhe

start_server: .obj/dhe_server
	.obj/dhe_server

clean:
	rm -rf .obj
