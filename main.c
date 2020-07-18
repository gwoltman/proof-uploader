/*----------------------------------------------------------------------
| Copyright 2020 Mersenne Research, Inc.  All rights reserved
|
| This program uploads a PRP proof.
+---------------------------------------------------------------------*/

static const char JUNK[]="Copyright 2020 Mersenne Research, Inc. All rights reserved";

#include "inttypes.h"
#include "fcntl.h"
#include "io.h"
#include "malloc.h"
#include "stdlib.h"
#include "stdio.h"
#include "memory.h"
#include "curl.h"
#include "common.h"
#include "md5.c"
#include "cjson.h"
#include "cjson.c"

/* This callback routine assembles the server's response to our proof_get_data request */

struct UploadArg {
	void	*buf;
	int	bufsize;
	int	received;
};

size_t WriteMemoryCallback (
	void	*ptr,
	size_t	size,
	size_t	nmemb,
	void	*data)
{
	size_t realsize = size * nmemb;
	struct UploadArg *info = (struct UploadArg *) data;

/* Truncate response to fit in our buffer (even though should not be necessary) */

	if (info->received + realsize <= info->bufsize) {
		memcpy ((char *) info->buf + info->received, ptr, realsize);
	} else {
		memcpy ((char *) info->buf + info->received, ptr, info->bufsize - info->received);
	}
	info->received += realsize;
	((char *)info->buf)[info->received] = 0;
	return realsize;
}

/* This callback routine sends a chunk to the server */

size_t ReadMemoryCallback (
	void	*ptr,
	size_t	size,
	size_t	nmemb,
	void	*data)
{
	size_t realsize = size * nmemb;
	struct UploadArg *info = (struct UploadArg *) data;

/* Truncate response to fit in our buffer (even though should not be necessary) */

	if (info->received + realsize <= info->bufsize) {
		memcpy ((char *) info->buf + info->received, ptr, realsize);
	} else {
		memcpy ((char *) info->buf + info->received, ptr, info->bufsize - info->received);
	}
	info->received += realsize;
	((char *)info->buf)[info->received] = 0;
	return realsize;
}

/* This callback is for dumping out cURL debug information */

int curl_trace_upload (
	CURL	*handle,
	curl_infotype type,
	char	*data,
	size_t	size,
	void	*userp)
{
	char	*text;
	char	buf[4096];
	int	len;

	switch (type) {
	case CURLINFO_TEXT:
		text = "== Info";
		break;
	case CURLINFO_HEADER_OUT:
		text = "=> Send header";
		break;
	case CURLINFO_DATA_OUT:
		text = "=> Send data";
		break;
	case CURLINFO_HEADER_IN:
		text = "<= Recv header";
		break;
	case CURLINFO_DATA_IN:
		text = "<= Recv data";
		size = 0;
		break;
	case CURLINFO_SSL_DATA_IN:
		text = "<= Recv SSL data";
		size = 0;
		break;
	case CURLINFO_SSL_DATA_OUT:
		text = "<= Send SSL data";
		break;
	default: /* in case a new one is introduced to shock us */
		return 0;
	}

/* Output the data. */

	strcpy (buf, text);
	strcat (buf, ": ");
	len = (int) strlen (buf);
	memcpy (buf + len, data, size);
	if (data[size-1] != '\n') {
		buf[len + size] = '\n';
		buf[len + size + 1] = 0;
	} else
		buf[len + size] = 0;
	printf (buf);

	return 0;
}


// Main entry point to upload one proof file

int main (int argc, char** argv)
{
	FILE	*fd;
	int	exponent, i, retcode;
	int	version, power, prp_base, hashlen;
	char	number[30];
	char	fileMD5[33];
	uint64_t filesize, offset;
	char	*filename, *user_id;

// Parse command line

	if (argc <= 2) goto noarg;
	user_id = argv[1];
	filename = argv[2];

// Compute the MD5 of the proof file

	md5_file (fileMD5, filename);
	printf ("MD5 of %s is %s\n", filename, fileMD5);

// Open the PRP proof file, parse the header to get the exponent

	fd = fopen (filename, "rb");

	fscanf (fd, "PRP PROOF\n");
	if (fscanf (fd, "VERSION=%d\n", &version) != 1 || version != 1) {
		printf ("Error getting version number from proof header\n");
		goto end;
	}
	if (fscanf (fd, "HASHSIZE=%d\n", &hashlen) != 1 || hashlen < 32 || hashlen > 64) {
		printf ("Error getting hash size from proof header\n");
		goto end;
	}
	if (fscanf (fd, "POWER=%d\n", &power) != 1 || power <= 0 || power >= 16) {
		printf ("Error getting power from proof header\n");
		goto end;
	}
	if (fscanf (fd, "BASE=%d\n", &prp_base) != 1) prp_base = 3;		// BASE is an optional prime95-only construct
	if (fscanf (fd, "NUMBER=%29s\n", number) != 1 || number[0] != 'M') {
		printf ("Error getting number from proof header\n");
		goto end;
	}

	exponent = atoi (&number[1]);
	printf ("Proof file exponent is %d\n", exponent);

// Get the PRP proof file size

	fseek (fd, 0, SEEK_END);
	filesize = ftell (fd);
	fseek (fd, 0, SEEK_SET);
	printf ("Filesize of %s is %" PRIu64 "\n", filename, filesize);

	// CURL Code to start upload

	CURL	*curl;
	CURLcode res;
	int	debug;
	char	url[512], buf[6000], errbuf[CURL_ERROR_SIZE];

/* Get debug logging flag */

	debug = 0;
 
/* Init the cURL structures */

	curl = curl_easy_init ();
	if (curl == NULL) { printf ("curl_easy_init failed\n"); goto exit; }
	curl_easy_setopt (curl, CURLOPT_NOPROGRESS, 1);

/* Give curl library the HTTP string to send */

	sprintf (url, "http://mersenne.org/proof_upload/?UserID=%s&Exponent=%d&FileSize=%" PRIu64 "&FileMD5=%s", user_id, exponent, filesize, fileMD5);
	curl_easy_setopt (curl, CURLOPT_URL, url);
	curl_easy_setopt (curl, CURLOPT_SSL_VERIFYPEER, FALSE);
	if (debug) printf ("URL: %s\n", url);

/* Setup function to receive the response */

	buf[0] = 0;
	struct UploadArg info;
	info.received = 0;
	info.buf = buf;
	info.bufsize = sizeof (buf) - 1;
	curl_easy_setopt (curl, CURLOPT_WRITEFUNCTION, WriteMemoryCallback);
	curl_easy_setopt (curl, CURLOPT_WRITEDATA, (void *) &info);

/* Output verbose debug information */

	if (debug >= 2) {
		curl_easy_setopt (curl, CURLOPT_DEBUGFUNCTION, curl_trace_upload);
		curl_easy_setopt (curl, CURLOPT_DEBUGDATA, NULL);
		curl_easy_setopt (curl, CURLOPT_VERBOSE, 1);
	}

/* Send the URL request */

	curl_easy_setopt (curl, CURLOPT_FOLLOWLOCATION, 1);
	curl_easy_setopt (curl, CURLOPT_NOSIGNAL, 1);
	curl_easy_setopt (curl, CURLOPT_CONNECTTIMEOUT, 180);
	curl_easy_setopt (curl, CURLOPT_TIMEOUT, 180);
	curl_easy_setopt (curl, CURLOPT_ERRORBUFFER, errbuf);
	res = curl_easy_perform (curl);
	if (res != CURLE_OK) {
		printf ("CURL library error: %s\n", errbuf);
		curl_easy_cleanup (curl);
		goto exit;
	}

/* Parse the response */

	char	*p;
	char	base_url[512], chunkMD5[33], *chunk;

	p = strstr (buf, "URLToUse");
	if (p == NULL) {
		printf ("Server response missing URLToUse: %s\n", buf);
		goto exit;
	}
	if (sscanf (p, "URLToUse=%511s\n", base_url) != 1) {
		printf ("Error parsing URLToUse: %s\n", buf);
		goto exit;
	}
	p = strstr (buf, "BytesAlreadyReceived");
	if (p == NULL) {
		printf ("Server response missing BytesAlreadyReceived: %s\n", buf);
		goto exit;
	}
	if (sscanf (p, "BytesAlreadyReceived=%" PRIu64 "\n", &offset) != 1) {
		printf ("Error parsing BytesAlreadyReceived: %s\n", buf);
		goto exit;
	}

/* Send the file 1MB at a time */

	chunk = (char *) malloc (5 * 1024 * 1024);

	while (offset < filesize) {

		int	datasize;

		fseek (fd, offset, SEEK_SET);
		datasize = fread (chunk, 1, 5 * 1024 * 1024, fd);

		if (datasize < 0) {
			printf ("Error reading proof file\n");
			goto exit;
		}
		
		md5_raw_input (chunkMD5, chunk, datasize);

		sprintf (url, "%s&FileMD5=%s&DataOffset=%" PRIu64 "&DataSize=%d&DataMD5=%s", base_url, fileMD5, offset, datasize, chunkMD5);
		curl_easy_setopt (curl, CURLOPT_URL, url);
		curl_easy_setopt (curl, CURLOPT_SSL_VERIFYPEER, FALSE);
		if (debug) printf ("URL: %s\n", url);

		curl_mime *mime;
		curl_mimepart *part;
		/* Build an HTTP form with a single field named "data", */
		mime = curl_mime_init (curl);
		part = curl_mime_addpart (mime);
		curl_mime_name (part, "Data");
		curl_mime_data (part, chunk, datasize);
		curl_easy_setopt (curl, CURLOPT_MIMEPOST, mime);

//BUG - Use CURLOPT_MAX_SEND_SPEED_LARGE ???
		
/* Setup function to receive the response */

		buf[0] = 0;
		info.received = 0;
		info.buf = buf;
		info.bufsize = sizeof (buf) - 1;
		curl_easy_setopt (curl, CURLOPT_WRITEFUNCTION, WriteMemoryCallback);
		curl_easy_setopt (curl, CURLOPT_WRITEDATA, (void *) &info);

/* Output verbose debug information */

		if (debug >= 2) {
			curl_easy_setopt (curl, CURLOPT_DEBUGFUNCTION, curl_trace_upload);
			curl_easy_setopt (curl, CURLOPT_DEBUGDATA, NULL);
			curl_easy_setopt (curl, CURLOPT_VERBOSE, 1);
		}

/* Send the URL request */

		curl_easy_setopt (curl, CURLOPT_FOLLOWLOCATION, 1);
		curl_easy_setopt (curl, CURLOPT_NOSIGNAL, 1);
		curl_easy_setopt (curl, CURLOPT_CONNECTTIMEOUT, 180);
		curl_easy_setopt (curl, CURLOPT_TIMEOUT, 180);
		curl_easy_setopt (curl, CURLOPT_ERRORBUFFER, errbuf);
		res = curl_easy_perform (curl);
		if (res != CURLE_OK) {
			printf ("CURL library error: %s\n", errbuf);
			curl_easy_cleanup (curl);
			goto exit;
		}

// Cleanup
		
		curl_mime_free (mime);
		
/* Parse the response */

		cJSON *json = cJSON_Parse(buf);

		char *string = cJSON_Print(json);
		printf ("\nJSON:\n%s", string);
		free (string);

		cJSON_Delete (json);

//	char	*p;
//
//	p = strstr (buf, "err");
//	if (p != NULL) {
//		printf ("err: %s\n", buf);
//	}
//	p = strstr (buf, "BytesRemaining");
//	if (p == NULL) {
//		printf ("Server response missing BytesRemaining: %s\n", buf);
//		goto exit;
//	}
//	if (sscanf (p, "BytesRemaining=%" PRIu64 "\n", &offset) != 1) {
//		printf ("Error parsing BytesAlreadyReceived: %s\n", buf);
//		goto exit;
//	}

/* Move file pointer along */

		offset += datasize;
	}

/* Cleanup */

	curl_easy_cleanup (curl);

/* Now loop sending chunks of the proof file */

// End program

	printf ("Verification cost %d squarings\n", (int) (0));
	return (0);

noarg:	printf ("Proof file name not given\n");
	return (1);
init_failed:
	printf ("gwsetup failed: %d\n", retcode);
	return (1);
oom:	printf ("Out of memory\n");
exit:	;
end:	return (1);
}
