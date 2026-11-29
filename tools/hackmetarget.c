// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.
//
// hackmetarget — стенд для проверки live-сканера AES-ключей Framework Proteus.
//
// Программа имитирует то, что делает UE4 при расшифровке pak-файла:
//   1. собирает 32-байтный ключ в рантайме (SHA-256 от пароля и домена);
//   2. вызывает AES_set_decrypt_key / AES_set_encrypt_key — на стеке
//      появляется расписание раундовых ключей;
//   3. прогоняет через AES-256-ECB буфер и повторяет цикл.
//
// Ключ намеренно не лежит в бинарнике: в .rodata есть только пароль и домен,
// поэтому статический поиск по файлу его не найдёт — только RAM-сканер.
//
// Режимы:
//   --mode stream  (по умолчанию) потоки непрерывно пересобирают ключ и
//                  расшифровывают/зашифровывают буфер. Расписание AES живёт
//                  на стеке почти всё время, поэтому сканер находит его за
//                  один проход. Адрес расписания печатается при старте.
//   --mode hold    на главном стеке и на стеке рабочего потока раскладываются
//                  encrypt/decrypt-расписания, печатаются их точные адреса,
//                  после чего процесс спит. Детерминированная проверка того,
//                  что сканер отдаёт правильный ключ и адрес.
//
// Сборка:
//   cc -O2 -g -Wall -Wextra -Wno-deprecated-declarations -pthread
//      -o hackmetarget tools/hackmetarget.c -lcrypto
//
// Запуск:
//   ./hackmetarget --mode stream
//   ./hackmetarget --mode hold --hold 120
//   ./hackmetarget --key 000102...1f      # фиксированный ключ (64 hex-символа)
//
// Вывод стабилен и предназначен для парсинга скриптом
// scripts/test_hackmetarget.sh:
//   [hm] pid=<pid> mode=<mode> key=<64 hex>
//   [hm] selftest=ok
//   [hm] enc_schedule=0x...   (stream: адрес на стеке потока-шифратора)
//   [hm] dec_schedule=0x...   (stream: адрес на стеке потока-дешифратора)
//   [hm] ready

#define _GNU_SOURCE

#include <openssl/aes.h>
#include <openssl/evp.h>

#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define KEY_LEN 32
#define BLOCK_LEN AES_BLOCK_SIZE
#define BYTES_PER_MB (1024u * 1024u)

// Домен отделяет стенд от любых других SHA-256-производных ключей.
static const char kDomain[] = "framework-proteus/hackmetarget/v1";

static volatile sig_atomic_t g_stop = 0;
static atomic_int g_schedules_printed = 0;

static void on_signal(int signal_number) {
    (void)signal_number;
    g_stop = 1;
}

static void sleep_ms(long milliseconds) {
    struct timespec ts;
    ts.tv_sec = milliseconds / 1000;
    ts.tv_nsec = (milliseconds % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static int hex_to_bytes(const char *hex, unsigned char *out, size_t out_len) {
    if (strlen(hex) != out_len * 2) {
        return -1;
    }

    for (size_t i = 0; i < out_len; i++) {
        unsigned int byte = 0;
        if (sscanf(hex + i * 2, "%2x", &byte) != 1) {
            return -1;
        }
        out[i] = (unsigned char)byte;
    }

    return 0;
}

// Собирает ключ из пароля в рантайме. В бинарнике нет готовых 32 байт ключа —
// только пароль и домен, поэтому ключ появляется лишь в памяти процесса.
static void assemble_key(const char *passphrase, unsigned char key[KEY_LEN]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned int digest_len = 0;

    if (ctx == NULL) {
        fprintf(stderr, "[hm] EVP_MD_CTX_new failed\n");
        exit(1);
    }

    int ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1
        && EVP_DigestUpdate(ctx, passphrase, strlen(passphrase)) == 1
        && EVP_DigestUpdate(ctx, kDomain, sizeof(kDomain) - 1) == 1
        && EVP_DigestFinal_ex(ctx, key, &digest_len) == 1
        && digest_len == KEY_LEN;

    EVP_MD_CTX_free(ctx);

    if (!ok) {
        fprintf(stderr, "[hm] SHA-256 key derivation failed\n");
        exit(1);
    }
}

// Стирает остатки AES-расписаний, оставшиеся в кадре стека после selftest:
// иначе сканер может найти «протухшую» копию по старому адресу и проверка
// точного адреса станет недетерминированной.
static __attribute__((noinline)) void scrub_stack(void) {
    volatile unsigned char pad[8192];
    for (size_t i = 0; i < sizeof(pad); i++) {
        pad[i] = 0;
    }
}

// Проверяет, что собранный ключ действительно шифрует и расшифровывает блок.
static __attribute__((noinline)) int selftest(const unsigned char key[KEY_LEN]) {
    unsigned char original[BLOCK_LEN];
    unsigned char block[BLOCK_LEN];
    AES_KEY encrypt_key;
    AES_KEY decrypt_key;

    memset(original, 0x5a, sizeof(original));
    memcpy(block, original, sizeof(block));

    if (AES_set_encrypt_key(key, KEY_LEN * 8, &encrypt_key) != 0) {
        return 0;
    }
    AES_ecb_encrypt(block, block, &encrypt_key, AES_ENCRYPT);

    if (memcmp(block, original, sizeof(block)) == 0) {
        return 0;
    }

    if (AES_set_decrypt_key(key, KEY_LEN * 8, &decrypt_key) != 0) {
        return 0;
    }
    AES_ecb_encrypt(block, block, &decrypt_key, AES_DECRYPT);

    return memcmp(block, original, sizeof(block)) == 0;
}

struct stream_args {
    const char *passphrase;
    const unsigned char *fixed_key;
    size_t work_mb;
    int encrypt;
};

// Непрерывно пересобирает ключ и гоняет AES по буферу. AES_KEY — локальная
// переменная, поэтому расписание раундовых ключей всё время лежит на стеке
// этого потока: именно его и должен найти RAM-сканер.
static void *stream_worker(void *opaque) {
    struct stream_args *args = opaque;
    const size_t work_len = args->work_mb * BYTES_PER_MB;
    unsigned char *buffer = malloc(work_len);

    if (buffer == NULL) {
        fprintf(stderr, "[hm] malloc(%zu) failed\n", work_len);
        exit(1);
    }
    memset(buffer, 0xa5, work_len);

    int first_iteration = 1;

    while (!g_stop) {
        unsigned char key[KEY_LEN];
        if (args->fixed_key != NULL) {
            memcpy(key, args->fixed_key, KEY_LEN);
        } else {
            assemble_key(args->passphrase, key);
        }

        if (args->encrypt) {
            AES_KEY aes_key;
            if (AES_set_encrypt_key(key, KEY_LEN * 8, &aes_key) != 0) {
                fprintf(stderr, "[hm] AES_set_encrypt_key failed\n");
                exit(1);
            }

            if (first_iteration) {
                printf("[hm] enc_schedule=%p\n", (void *)&aes_key);
                fflush(stdout);
                atomic_fetch_add(&g_schedules_printed, 1);
            }

            for (size_t offset = 0; offset + BLOCK_LEN <= work_len && !g_stop;
                 offset += BLOCK_LEN) {
                AES_ecb_encrypt(buffer + offset, buffer + offset, &aes_key, AES_ENCRYPT);
            }
        } else {
            AES_KEY aes_key;
            if (AES_set_decrypt_key(key, KEY_LEN * 8, &aes_key) != 0) {
                fprintf(stderr, "[hm] AES_set_decrypt_key failed\n");
                exit(1);
            }

            if (first_iteration) {
                printf("[hm] dec_schedule=%p\n", (void *)&aes_key);
                fflush(stdout);
                atomic_fetch_add(&g_schedules_printed, 1);
            }

            for (size_t offset = 0; offset + BLOCK_LEN <= work_len && !g_stop;
                 offset += BLOCK_LEN) {
                AES_ecb_encrypt(buffer + offset, buffer + offset, &aes_key, AES_DECRYPT);
            }
        }

        first_iteration = 0;
    }

    // Не даём компилятору выбросить буфер вместе с обращениями к нему.
    volatile unsigned char sink = buffer[0];
    (void)sink;
    free(buffer);

    return NULL;
}

// Раскладывает расписание по адресу, который принадлежит вызывающему кадру
// стека, и печатает этот адрес. Живучесть кадра обеспечивает вызывающий.
static void plant_schedule(
    unsigned char *schedule,
    const unsigned char key[KEY_LEN],
    int encrypt,
    const char *label
) {
    if (encrypt) {
        AES_set_encrypt_key(key, KEY_LEN * 8, (AES_KEY *)schedule);
    } else {
        AES_set_decrypt_key(key, KEY_LEN * 8, (AES_KEY *)schedule);
    }

    printf("[hm] %s_schedule=%p\n", label, (void *)schedule);
    fflush(stdout);
    atomic_fetch_add(&g_schedules_printed, 1);
}

struct hold_args {
    unsigned char key[KEY_LEN];
};

static void *hold_worker(void *opaque) {
    struct hold_args *args = opaque;
    unsigned char schedule[sizeof(AES_KEY)] __attribute__((aligned(16)));

    plant_schedule(schedule, args->key, 0, "dec");

    while (!g_stop) {
        sleep_ms(50);
    }

    // Обращение после ожидания гарантирует, что кадр стека не оптимизирован.
    volatile unsigned char sink = schedule[0];
    (void)sink;
    return NULL;
}

static void usage(const char *program) {
    fprintf(stderr,
            "usage: %s [options]\n"
            "  --mode stream|hold   stream (default): continuous AES on thread stacks\n"
            "                       hold: plant schedules at known addresses\n"
            "  --hold SECONDS       hold-mode lifetime (default 60)\n"
            "  --threads N          stream worker threads (default 2)\n"
            "  --work-mb N          per-thread buffer in MiB (default 32)\n"
            "  --pass STR           passphrase for key derivation (default \"stray\")\n"
            "  --key HEX            fixed 32-byte key as 64 hex chars\n",
            program);
}

int main(int argc, char **argv) {
    const char *mode = "stream";
    const char *passphrase = "stray";
    long hold_seconds = 60;
    long threads = 2;
    long work_mb = 32;
    const char *key_hex = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            mode = argv[++i];
        } else if (strcmp(argv[i], "--hold") == 0 && i + 1 < argc) {
            hold_seconds = strtol(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            threads = strtol(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--work-mb") == 0 && i + 1 < argc) {
            work_mb = strtol(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--pass") == 0 && i + 1 < argc) {
            passphrase = argv[++i];
        } else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
            key_hex = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "[hm] unknown argument: %s\n", argv[i]);
            usage(argv[0]);
            return 2;
        }
    }

    if (strcmp(mode, "stream") != 0 && strcmp(mode, "hold") != 0) {
        fprintf(stderr, "[hm] unsupported mode: %s\n", mode);
        return 2;
    }
    if (hold_seconds <= 0) {
        hold_seconds = 60;
    }
    if (threads < 1) {
        threads = 1;
    }
    if (work_mb < 1) {
        work_mb = 1;
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    unsigned char key[KEY_LEN];
    if (key_hex != NULL) {
        if (hex_to_bytes(key_hex, key, KEY_LEN) != 0) {
            fprintf(stderr, "[hm] --key expects exactly 64 hex characters\n");
            return 2;
        }
    } else {
        assemble_key(passphrase, key);
    }

    printf("[hm] pid=%ld mode=%s key=", (long)getpid(), mode);
    for (size_t i = 0; i < KEY_LEN; i++) {
        printf("%02x", key[i]);
    }
    printf("\n");
    printf("[hm] selftest=%s\n", selftest(key) ? "ok" : "fail");
    fflush(stdout);

    // Убираем из стека main остатки расписаний selftest, чтобы проверка
    // адресов ниже была детерминированной.
    scrub_stack();

    if (strcmp(mode, "hold") == 0) {
        struct hold_args args;
        memcpy(args.key, key, KEY_LEN);

        unsigned char schedule[sizeof(AES_KEY)] __attribute__((aligned(16)));

        pthread_t worker;
        if (pthread_create(&worker, NULL, hold_worker, &args) != 0) {
            fprintf(stderr, "[hm] pthread_create failed\n");
            return 1;
        }

        // Главный поток держит encrypt-расписание, рабочий — decrypt.
        plant_schedule(schedule, key, 1, "enc");

        while (atomic_load(&g_schedules_printed) < 2 && !g_stop) {
            sleep_ms(5);
        }
        printf("[hm] ready\n");
        fflush(stdout);

        const int64_t deadline = (int64_t)time(NULL) + hold_seconds;
        while (!g_stop) {
            if ((int64_t)time(NULL) >= deadline) {
                break;
            }
            sleep_ms(50);
        }

        // Кадр main остаётся живым до этой точки, поэтому расписание валидно.
        volatile unsigned char sink = schedule[0];
        (void)sink;

        g_stop = 1;
        pthread_join(worker, NULL);
        return 0;
    }

    // stream: половина потоков шифрует, половина расшифровывает — проверяются
    // оба типа расписания AES.
    pthread_t workers[threads];
    struct stream_args args[threads];
    long created = 0;

    for (long i = 0; i < threads; i++) {
        args[i].passphrase = passphrase;
        args[i].fixed_key = key_hex != NULL ? key : NULL;
        args[i].work_mb = (size_t)work_mb;
        args[i].encrypt = (int)(i % 2);

        if (pthread_create(&workers[i], NULL, stream_worker, &args[i]) != 0) {
            fprintf(stderr, "[hm] pthread_create failed for thread %ld\n", i);
            g_stop = 1;
            break;
        }
        created++;
    }

    if (created == 0) {
        return 1;
    }

    while (atomic_load(&g_schedules_printed) < created && !g_stop) {
        sleep_ms(5);
    }
    printf("[hm] ready\n");
    fflush(stdout);

    while (!g_stop) {
        sleep_ms(100);
    }

    for (long i = 0; i < created; i++) {
        pthread_join(workers[i], NULL);
    }

    return 0;
}
