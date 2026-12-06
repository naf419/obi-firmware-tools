// arm-unknown-linux-gnueabi-gcc cert_expiration_check.c -o cert_expiration_check -I /path/to/openssl-1.0.1i/include -L /path/to/8680/dump/lib/ -L /path/to/8680/dump/usr/lib -l crypto
// *or*
// gcc cert_expiration_check.c -o cert_expiration_check -lcrypto

#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <openssl/rc4.h>
#include <openssl/bio.h>
#include <openssl/md5.h>
#include <openssl/x509.h>
#include <openssl/asn1.h>

static const int OFFSET_UNIT_INFO = 0x40000;
static const int UNIT_INFO_HEADER_LEN = 0x60;

// Unix timestamp for January 1, 2026, 00:00:00 UTC
#define MINIMUM_VALID_TIMESTAMP 1767225600

int is_system_time_invalid(void) {
    time_t current_time = time(NULL);

    // 1. Check if time() failed completely (-1)
    if (current_time == (time_t)-1) {
        return 1; // Time is invalid
    }

    // 2. Check if the time is older than our reasonable minimum baseline
    if (current_time < MINIMUM_VALID_TIMESTAMP) {
        return 1; // Time is invalid
    }

    return 0; // Time is valid
}

// Print the expiration timestamp inline right after the status
void print_time(ASN1_TIME *time) {
    BIO *bio_out = BIO_new_fp(stdout, BIO_NOCLOSE);
    if (bio_out) {
        ASN1_TIME_print(bio_out, time);
        BIO_free(bio_out);
    }
}


/**
 * OpenSSL 1.0.1 compatibility function mimicking OpenSSL 3.0+ X509_cmp_timeframe().
 * Evaluates target boundaries against the current machine time.
 * 
 * Returns:
 *  -1 : Current time is BEFORE 'start' (Not Yet Valid)
 *   1 : Current time is AFTER 'end' (Expired)
 *   0 : Current time is within the timeframe window, OR on parsing errors.
 */
int X509_cmp_timeframe(const ASN1_TIME *start, const ASN1_TIME *end) 
{
    // 1. Validate 'start' boundary (notBefore)
    if (start != NULL) {
        // Returns 1 if 'start' is later than current time, -1 if earlier, 0 on error
        int cmp_start = X509_cmp_current_time(start);
        
        if (cmp_start > 0) {
            return -1; // Current time is BEFORE start
        }
    }

    // 2. Validate 'end' boundary (notAfter)
    if (end != NULL) {
        // Returns 1 if 'end' is later than current time, -1 if earlier, 0 on error
        int cmp_end = X509_cmp_current_time(end);
        
        if (cmp_end < 0) {
            return 1; // Current time is AFTER end
        }
    }

    // Current time falls within range (or boundaries were NULL / unparseable)
    return 0;
}

int check_expiration(const unsigned char *der_buffer, long der_len) {
    const unsigned char *p = der_buffer;
    
    // Parse the DER-encoded buffer
    X509 *cert = d2i_X509(NULL, &p, der_len);
    if (cert == NULL) {
        printf("ERROR: Failed to parse certificate\n");
        return 0;
    }

    // Get the expiration date
    ASN1_TIME *not_after = X509_get_notAfter(cert);
    if (not_after == NULL) {
        printf("ERROR: Could not retrieve expiration time\n");
        X509_free(cert);
        return 0;
    }

    // Get the start date
    ASN1_TIME *not_before = X509_get_notBefore(cert);
    if (not_before == NULL) {
        printf("ERROR: Could not retrieve start time\n");
        X509_free(cert);
        return 0;
    }

    // Get current system date
    ASN1_TIME *now = ASN1_TIME_new();
    if (!now) {
        fprintf(stderr, "ERROR: Could not retreive current time\n");
        return 0;
    }
    ASN1_TIME_set(now, time(NULL));

    printf("current system date: ");
    print_time(now);
    printf("\n");
    printf("cert notBefore     : ");
    print_time(not_before);
    printf("\n");
    printf("cert notAfter      : ");
    print_time(not_after);
    printf("\n\n");

    time_t baseline = (time_t)MINIMUM_VALID_TIMESTAMP;
    int time_cmp_system = X509_cmp_time(now, &baseline);
    if (time_cmp_system < 0) {
        printf("ERROR: system clock is not set correctly (or you have time-travelled)\n");
        return -1;
    }

    // Determine if current time is between not_before and not_after dates
    // Returns: -1 if the system time is before not_before date
    //           1 if the system time is after not_after date
    //           0 if system time is in range
    int time_cmp = X509_cmp_timeframe(not_before, not_after);
    if (time_cmp == 1) {
        printf("EXPIRED ");
        print_time(not_after);
        printf("\n");
    } else if (time_cmp == -1) {
        printf("INVALID UNTIL ");
        print_time(not_before);
        printf("\n");
    } else {
        printf("VALID\n");
    }

    X509_free(cert);

    return time_cmp == 0;
}

int main(int argc, char** argv)
{
    int i;

    FILE* fd;
    if (argc < 2)
      fd = fopen("/dev/mtd6ro", "rb");
    else
      fd = fopen(argv[1], "rb");


    unsigned char temp_header[UNIT_INFO_HEADER_LEN];
    fseek(fd, OFFSET_UNIT_INFO, SEEK_SET);
    fread(temp_header, UNIT_INFO_HEADER_LEN, 1, fd);

    int tot_length = ntohl(*(unsigned int*)&temp_header[0x28]);
    int enc_offset = ntohl(*(unsigned int*)&temp_header[0x34]);

    int enc_len = tot_length - enc_offset;
    int header_len = enc_offset;

    static const char* SALT = "thisisthesecretofobihaimfd";
    static const int SALT_LEN = 26;

    unsigned char* headertext = (unsigned char*) malloc(header_len+SALT_LEN);
    unsigned char* ciphertext = (unsigned char*) malloc(enc_len);
    unsigned char* plaintext  = (unsigned char*) malloc(enc_len);

    fseek(fd, OFFSET_UNIT_INFO, SEEK_SET);
    fread(headertext, header_len, 1, fd);

    fseek(fd, OFFSET_UNIT_INFO+enc_offset, SEEK_SET);
    fread(ciphertext, enc_len, 1, fd);

    
    memcpy(&headertext[header_len], SALT, SALT_LEN);
    for (i = 0x14; i < 0x24; ++i)
      headertext[i] = 0xff;
    unsigned char md5[16];


    MD5_CTX c;
    MD5_Init(&c);
    MD5_Update(&c, headertext, header_len+SALT_LEN);
    MD5_Final(md5, &c);
    

    static const int KEY_LENGTH = 15;
    unsigned char keytext[KEY_LENGTH];
    memcpy(keytext, md5, KEY_LENGTH);

    RC4_KEY key;
    RC4_set_key(&key, KEY_LENGTH, keytext);
    RC4(&key, enc_len, ciphertext, plaintext);

    int crt_off = ntohl(*(unsigned int*)&headertext[0x4c]);
    int crt_len = ntohl(*(unsigned int*)&headertext[0x50]);

    int ret = check_expiration(&plaintext[crt_off-enc_offset], crt_len);

    free(headertext);
    free(ciphertext);
    free(plaintext);

    return ret;
}

