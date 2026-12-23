#ifndef POLITEHNICA_LAB4_DHE
#define POLITEHNICA_LAB4_DHE

#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>

#define MAXSIZE		(4096)
#define PUB_KEY_LEN	(256)
#define ERR_SOCKET	(2)
#define ERR_CONN	(3)

#define CHECK(assertion, call_description)		\
	do {	if (!(assertion)) {			\
			fprintf(stderr, "(%s, %d): ",	\
				__FILE__, __LINE__);	\
			perror(call_description);	\
			exit(EXIT_FAILURE);		\
		}					\
	} while (0)

EVP_PKEY *__read_pg_from_file(const char *filename);
void my_receive(int sockfd, unsigned char *buffer, int length);
void send_all(int sockfd, const unsigned char *buffer, size_t length);
void write_all(int fd, const unsigned char *buffer, size_t length);

#endif
