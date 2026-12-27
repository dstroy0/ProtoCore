#pragma once
#include "embed_types.h"

typedef void *QueueHandle_t;
typedef struct
{
    embed_u8 _opaque[8];
} StaticQueue_t;

#define pdTRUE 1
#define pdFALSE 0
