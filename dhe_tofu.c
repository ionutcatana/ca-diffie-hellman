#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dhe.h"

static char *base64_encode(const unsigned char *data, size_t len) {
	size_t out_len = 4 * ((len + 2) / 3);
	char *out = malloc(out_len + 1);
	CHECK(out != NULL, "malloc");
	int encoded = EVP_EncodeBlock((unsigned char *)out, data, (int)len);
	CHECK(encoded >= 0, "EVP_EncodeBlock");
	out[encoded] = '\0';
	return out;
}

int tofu_verify_or_store(const char *known_hosts_path, const char *host,
			 const unsigned char *pub_der, size_t pub_len) {
	char *current_b64 = base64_encode(pub_der, pub_len);

	FILE *fp = fopen(known_hosts_path, "r");
	if (fp != NULL) {
		char *line = NULL;
		size_t cap = 0;
		ssize_t nread;
		while ((nread = getline(&line, &cap, fp)) != -1) {
			while (nread > 0 && (line[nread - 1] == '\n' || line[nread - 1] == '\r')) {
				line[--nread] = '\0';
			}
			char *space = strchr(line, ' ');
			if (space == NULL) {
				continue;
			}
			*space = '\0';
			const char *stored_host = line;
			const char *stored_key = space + 1;

			if (strcmp(stored_host, host) == 0) {
				int match = (strcmp(stored_key, current_b64) == 0);
				free(line);
				fclose(fp);
				free(current_b64);

				if (match) {
					printf("[client] TOFU: Host '%s' key matches %s. Connection established.\n",
					       host, known_hosts_path);
					return 1;
				}
				fprintf(stderr,
					"[client] ERROR: REMOTE HOST IDENTIFICATION HAS CHANGED!\n"
					"[client] Server '%s' presented a different public key than stored in %s.\n"
					"[client] Possible man-in-the-middle attack! Aborting connection.\n",
					host, known_hosts_path);
				return 0;
			}
		}
		free(line);
		fclose(fp);
	}

	fp = fopen(known_hosts_path, "a");
	CHECK(fp != NULL, "fopen known_hosts");
	fprintf(fp, "%s %s\n", host, current_b64);
	fclose(fp);
	free(current_b64);

	printf("[client] TOFU: First connection to '%s'. Stored host key in %s (trusted on first use).\n",
	       host, known_hosts_path);
	return 1;
}
