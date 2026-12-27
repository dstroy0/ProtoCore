// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main_shim.cpp
 * @brief The board test of the C library names, the C++ names and the start names of src/ports/esp.
 *
 * It needs no network. Each case prints one line with PASS or FAIL, and the last line has the counts. The run starts
 * again after ten seconds. Thus a reader that opens the port late gets a full run.
 *
 * Each call goes through the compiler as a sketch makes it. Thus the words of a 64-bit argument are where the die
 * passes them.
 */

#include <Arduino.h>
#include <LittleFS.h>

#include "esp_wifi.h"
#include "protocore.h"

static unsigned int s_passed;
static unsigned int s_failed;

static void check(const char *name, bool good)
{
    if (good)
    {
        s_passed++;
    }
    else
    {
        s_failed++;
    }
    Serial.printf("%s %s\n", good ? "PASS" : "FAIL", name);
}

static bool same(const char *left, const char *right)
{
    return strcmp(left, right) == 0;
}

static void format_cases()
{
    char text[96];

    snprintf(text, EMBED_SIZEOF(text), "%llu|%d|%llx", 1234567890123456789ULL, 7, 0xfedcba9876543210ULL);
    check("snprintf 64 bits", same(text, "1234567890123456789|7|fedcba9876543210"));
    sprintf(text, "%d|%llu|%d|%d|%lld", 1, 9876543210ULL, 2, 3, -9876543210LL);
    check("sprintf 64 bits", same(text, "1|9876543210|2|3|-9876543210"));
    snprintf(text, EMBED_SIZEOF(text), "%s|%*lld|%.3f|%c", "ab", 5, -5LL, 2.5, 'z');
    check("snprintf star, double and char", same(text, "ab|   -5|2.500|z"));
    check("snprintf cut", snprintf(text, 4, "%s", "abcdef") == 6 && same(text, "abc"));
    // String::format of the core calls vsnprintf with the list of its caller
    check("vsnprintf 64 bits", String(1234567890123456789LL) == "1234567890123456789");
    printf("printf %llu %d %s\n", 1234567890123456789ULL, 7, "want 1234567890123456789 7");
}

static int order_of_ints(const void *left, const void *right)
{
    return *(const int *)left - *(const int *)right;
}

// Some dies have these functions in the ROM, and the others take them from the library.
static void number_cases()
{
    int values[5] = {5, -1, 4, 0, 5};
    qsort(values, 5, EMBED_SIZEOF(values[0]), order_of_ints);
    check("qsort", values[0] == -1 && values[1] == 0 && values[2] == 4 && values[3] == 5 && values[4] == 5);
    char text[34];
    check("itoa", same(itoa(-120, text, 10), "-120") && same(itoa(255, text, 16), "ff"));
    volatile int number = -17;
    const div_t parts = div(number, 5);
    check("div", parts.quot == -3 && parts.rem == -2);
    volatile double value = -2.5;
    check("floor", floor(value) == -3.0);
}

// The release 2.0.3 put these names in the archives of the installed ESP32 package. Such a package must still link.
extern "C" int protocore_blob_printf(const char *format, ...);
extern "C" int protocore_blob_fprintf(FILE *stream, const char *format, ...);
extern "C" int protocore_blob_sprintf(char *out, const char *format, ...);
extern "C" int protocore_blob_snprintf(char *out, embed_word size, const char *format, ...);
extern "C" int protocore_blob_putchar(int character);
extern "C" int protocore_blob_puts(const char *text);
extern "C" int protocore_blob_fputc(int character, FILE *stream);
extern "C" int protocore_blob_fputs(const char *text, FILE *stream);
extern "C" embed_word protocore_blob_fwrite(const void *data, embed_word size, embed_word count, FILE *stream);

static void changed_package_cases()
{
    char text[32];
    protocore_blob_snprintf(text, EMBED_SIZEOF(text), "%d|%llu", 7, 9876543210ULL);
    check("snprintf of a changed package", same(text, "7|9876543210"));
    protocore_blob_sprintf(text, "%s", "ab");
    check("sprintf of a changed package", same(text, "ab"));
    check("printf of a changed package", protocore_blob_printf("%s", "a") == 1 && protocore_blob_putchar('b') == 'b');
    check("puts of a changed package", protocore_blob_puts("c") >= 0);
    check("streams of a changed package",
          protocore_blob_fprintf(stdout, "%d", 1) == 1 && protocore_blob_fputc('2', stdout) == '2' &&
              protocore_blob_fputs("3\n", stdout) >= 0 && protocore_blob_fwrite("4\n", 1, 2, stdout) == 2u);
}

static void log_list_case()
{
    // esp_log_write passes a list to vprintf. The console shows the text, and the count of its bytes comes back.
    esp_log_level_set("shim", ESP_LOG_INFO);
    esp_log_write(ESP_LOG_ERROR, "shim", "vprintf %d %llu want 7 9876543210\n", 7, 9876543210ULL);
    check("vprintf returns", true);
}

static void file_cases()
{
    const char *const path = "/littlefs/shim.txt";
    char text[64];

    remove(path);
    check("fopen of no file", fopen(path, "r") == EMBED_NULL && errno == ENOENT);
    check("fopen of a bad mode", fopen(path, "q") == EMBED_NULL && errno == EINVAL);

    FILE *file = fopen(path, "w");
    check("fopen to write", file != EMBED_NULL);
    if (file == EMBED_NULL)
    {
        return;
    }
    check("fprintf to a file", fprintf(file, "%s %llu\n", "first", 9876543210ULL) == 17);
    check("fputs, fputc and fwrite",
          fputs("second\n", file) >= 0 && fputc('x', file) == 'x' && fwrite("yz", 1, 2, file) == 2);
    check("ftell", ftell(file) == 27);
    check("fclose", fclose(file) == 0);

    file = fopen(path, "r");
    check("fopen to read", file != EMBED_NULL);
    if (file == EMBED_NULL)
    {
        return;
    }
    check("fgets line 1", fgets(text, EMBED_SIZEOF(text), file) != EMBED_NULL && same(text, "first 9876543210\n"));
    check("ftell after a line", ftell(file) == 17);
    check("fgetc and ungetc",
          fgetc(file) == 's' && ungetc('S', file) == 'S' && ftell(file) == 17 && fgetc(file) == 'S');
    check("fgets rest of line 2", fgets(text, EMBED_SIZEOF(text), file) != EMBED_NULL && same(text, "econd\n"));
    check("fgets of the last bytes",
          fgets(text, EMBED_SIZEOF(text), file) != EMBED_NULL && same(text, "xyz") && feof(file) != 0);
    check("fgets at the end", fgets(text, EMBED_SIZEOF(text), file) == EMBED_NULL);
    check("fseek", fseek(file, -3, SEEK_END) == 0 && feof(file) == 0 && fread(text, 1, 8, file) == 3 && text[0] == 'x');
    rewind(file);
    check("rewind", ftell(file) == 0 && fgets(text, 4, file) != EMBED_NULL && same(text, "fir"));
    fclose(file);

    file = fopen(path, "a+");
    check("append", file != EMBED_NULL && ftell(file) == 27 && fputs("!", file) >= 0 && fclose(file) == 0);
    struct stat facts;
    check("stat", stat(path, &facts) == 0 && facts.st_size == 28);

    FILE *open_files[16];
    embed_word count = 0;
    while (count < 16 && (open_files[count] = fopen(path, "r")) != EMBED_NULL)
    {
        count++;
    }
    for (embed_word index = 0; index < count; index++)
    {
        fclose(open_files[index]);
    }
    Serial.printf("streams open at one time: %u\n", (unsigned int)count);
    check("a refusal past the last stream", count >= 1 && count < 16);
    check("a stream after the refusal", (file = fopen(path, "r")) != EMBED_NULL && fclose(file) == 0);

    File sketch_file = LittleFS.open("/shim.txt", "r");
    check("File of the core",
          sketch_file && sketch_file.size() == 28 && sketch_file.readStringUntil('\n') == "first 9876543210");
    sketch_file.close();
    check("rename and remove",
          rename(path, "/littlefs/other.txt") == 0 && remove("/littlefs/other.txt") == 0 && stat(path, &facts) != 0);
}

static void scan_and_time_cases()
{
    int number = 0;
    char word[8] = {0};

    check("sscanf", sscanf("42 abc", "%d %7s", &number, word) == 2 && number == 42 && same(word, "abc"));
    setenv("TZ", "EST5EDT,M3.2.0,M11.1.0", 1);
    tzset();
    const time_t seconds = 1750000000;
    struct tm parts;
    localtime_r(&seconds, &parts);
    check("localtime_r with a zone",
          parts.tm_year == 125 && parts.tm_mon == 5 && parts.tm_mday == 15 && parts.tm_hour == 11);
    check("mktime", mktime(&parts) == seconds);
    struct timeval now;
    check("gettimeofday and time", gettimeofday(&now, EMBED_NULL) == 0 && time(EMBED_NULL) >= now.tv_sec);
}

static void task_with_state(void *done)
{
    // localtime takes memory for the task. The end of the task gives it back.
    const time_t seconds = 1750000000;
    (void)localtime(&seconds);
    *(volatile bool *)done = true;
    vTaskDelete(EMBED_NULL);
}

static void cxx_cases()
{
    const embed_u32 before = ESP.getFreeHeap();
    int *const numbers = new int[100];
    numbers[99] = 5;
    check("new and delete", numbers != EMBED_NULL && ESP.getFreeHeap() < before);
    delete[] numbers;
    check("new with nothrow", new (std::nothrow) embed_u8[0x7fffff00] == EMBED_NULL);
    {
        std::shared_ptr<String> shared = std::make_shared<String>("shared");
        std::shared_ptr<String> second = shared;
        check("std::shared_ptr", shared.use_count() == 2 && *second == "shared");
    }
    check("the heap is whole again", ESP.getFreeHeap() == before);

    embed_u32 at_start = 0;
    for (int round = 0; round < 4; round++)
    {
        volatile bool done = false;
        xTaskCreate(task_with_state, "state", 4096, (void *)&done, 1, EMBED_NULL);
        while (!done)
        {
            delay(10);
        }
        delay(300);
        if (round == 0)
        {
            at_start = ESP.getFreeHeap();
        }
    }
    check("a task gives its state back", ESP.getFreeHeap() == at_start);
}

static void wifi_cases()
{
    check("a Wi-Fi password of seven characters is a refusal", !init_wifi_physical("network", "1234567"));
    check("the radio starts", init_wifi_radio_physical(1));
    wifi_scan_config_t scan = {};
    embed_u16 count = 0;
    const bool scanned = esp_wifi_scan_start(&scan, true) == ESP_OK && esp_wifi_scan_get_ap_num(&count) == ESP_OK;
    Serial.printf("access points: %u\n", (unsigned int)count);
    check("the radio scans", scanned);
    esp_wifi_clear_ap_list();
}

void setup()
{
    Serial.begin(115200);
    delay(2000);
    check("mount", LittleFS.begin(true));
}

void loop()
{
    s_passed = 0;
    s_failed = 0;
    format_cases();
    log_list_case();
    changed_package_cases();
    number_cases();
    file_cases();
    scan_and_time_cases();
    cxx_cases();
    wifi_cases();
    Serial.printf("SHIM %u passed, %u failed\n", s_passed, s_failed);
    delay(10000);
}
