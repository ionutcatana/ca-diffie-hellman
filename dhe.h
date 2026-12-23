#ifndef POLITEHNICA_LAB4_DHE
#define POLITEHNICA_LAB4_DHE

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

#endif
