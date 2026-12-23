#include <sys/socket.h>

#include "dhe.h"

void my_receive(int sockfd, unsigned char *buffer, int length) {
	int bytes_received = 0;
	while (bytes_received < length) {
		int rc = recv(sockfd, buffer + bytes_received, length - bytes_received, 0);
		CHECK(rc >= 0, "recv");

		bytes_received += rc;
	}
}
