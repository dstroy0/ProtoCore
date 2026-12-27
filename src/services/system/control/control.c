// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file control.c
 * @brief PID control law (pure single-precision float; FPU-accelerated on ESP32 / ESP32-S3).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_CONTROL

#include "memoria_operor/memoria_operor.h"
#include "services/system/control/control.h"

EMBED_BEGIN_DECLS

// clamp helper is control_clamp() from control.h (inline) - reused here, not re-declared.

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_control_pid_reset(const embed_u8 *work);

void protocore_control_pid_init(const embed_u8 *work)
{
    Pid *p = ControlV.pid_init_args.p;
    float kp = ControlV.pid_init_args.kp;
    float ki = ControlV.pid_init_args.ki;
    float kd = ControlV.pid_init_args.kd;

    if (!p)
    {
        return;
    }
    p->kp = kp;
    p->ki = ki;
    p->kd = kd;
    p->kff = 0.0f;
    p->out_min = -CONTROL_UNBOUNDED;
    p->out_max = CONTROL_UNBOUNDED;
    p->integ_min = -CONTROL_UNBOUNDED;
    p->integ_max = CONTROL_UNBOUNDED;
    p->d_alpha = 0.0f;
    p->dt = 0.0f;
    p->inv_dt = 0.0f;
    ControlV.pid_reset_args.p = p;
    protocore_control_pid_reset(work);
}

void protocore_control_pid_set_rate(const embed_u8 *work)
{
    (void)work;
    Pid *p = ControlV.pid_set_rate_args.p;
    float dt = ControlV.pid_set_rate_args.dt;

    if (p && dt > 0.0f)
    {
        p->dt = dt;
        p->inv_dt = 1.0f / dt;
    }
}

void protocore_control_pid_set_output_limits(const embed_u8 *work)
{
    (void)work;
    Pid *p = ControlV.pid_set_output_limits_args.p;
    float lo = ControlV.pid_set_output_limits_args.lo;
    float hi = ControlV.pid_set_output_limits_args.hi;

    if (p)
    {
        p->out_min = lo;
        p->out_max = hi;
    }
}

void protocore_control_pid_set_integral_limits(const embed_u8 *work)
{
    (void)work;
    Pid *p = ControlV.pid_set_integral_limits_args.p;
    float lo = ControlV.pid_set_integral_limits_args.lo;
    float hi = ControlV.pid_set_integral_limits_args.hi;

    if (p)
    {
        p->integ_min = lo;
        p->integ_max = hi;
    }
}

void protocore_control_pid_set_derivative_filter(const embed_u8 *work)
{
    (void)work;
    Pid *p = ControlV.pid_set_derivative_filter_args.p;
    float alpha = ControlV.pid_set_derivative_filter_args.alpha;

    if (p)
    {
        p->d_alpha = alpha;
    }
}

void protocore_control_pid_set_feedforward(const embed_u8 *work)
{
    (void)work;
    Pid *p = ControlV.pid_set_feedforward_args.p;
    float kff = ControlV.pid_set_feedforward_args.kff;

    if (p)
    {
        p->kff = kff;
    }
}

void protocore_control_pid_reset(const embed_u8 *work)
{
    (void)work;
    Pid *p = ControlV.pid_reset_args.p;

    if (!p)
    {
        return;
    }
    p->integ = 0.0f;
    p->prev_meas = 0.0f;
    p->d_filt = 0.0f;
    p->primed = EMBED_FALSE;
}

// pid_update() is defined inline in control.h (zero call overhead); this TU just uses it below.

void protocore_control_pid_update_n(const embed_u8 *work)
{
    (void)work;
    Pid *p = ControlV.pid_update_n_args.p;
    const float *setpoint = ControlV.pid_update_n_args.setpoint;
    const float *measurement = ControlV.pid_update_n_args.measurement;
    float dt = ControlV.pid_update_n_args.dt;
    float *out = ControlV.pid_update_n_args.out;
    embed_u8 n = ControlV.pid_update_n_args.n;

    if (!p || !setpoint || !measurement || !out)
    {
        return;
    }
    for (embed_u8 i = 0; i < n; i++)
    {
        out[i] = pid_update(&p[i], setpoint[i], measurement[i], dt);
    }
}

// --- dense-binary log packers (little-endian; see the PID_LOG_* format in control.h) ---

static embed_word put_u16le(embed_u8 *p, embed_u16 v)
{
    p[0] = (embed_u8)(v & 0xFF);
    p[1] = (embed_u8)(v >> 8);
    return 2;
}

static embed_word put_u32le(embed_u8 *p, embed_u32 v)
{
    p[0] = (embed_u8)(v & 0xFF);
    p[1] = (embed_u8)((v >> 8) & 0xFF);
    p[2] = (embed_u8)((v >> 16) & 0xFF);
    p[3] = (embed_u8)((v >> 24) & 0xFF);
    return 4;
}

static embed_word put_f32le(embed_u8 *p, float v)
{
    embed_u32 u;
    // reinterpret the IEEE-754 bits, then emit little-endian
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &u, .src = &v, .bytes = 4);
    return put_u32le(p, u);
}

void protocore_control_pid_log_header(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = ControlV.pid_log_header_args.buf;
    embed_word cap = ControlV.pid_log_header_args.cap;
    const Pid *p = ControlV.pid_log_header_args.p;
    float dt = ControlV.pid_log_header_args.dt;

    if (!buf || !p || cap < PID_LOG_HEADER_LEN)
    {
        ControlV.n = 0;
        return;
    }
    embed_word o = 0;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = PID_LOG_MAGIC, .bytes = 4);
    o += 4;
    buf[o++] = PID_LOG_VERSION;
    buf[o++] = 0; // flags (reserved)
    o += put_u16le(buf + o, 0);
    o += put_f32le(buf + o, dt);
    o += put_f32le(buf + o, p->kp);
    o += put_f32le(buf + o, p->ki);
    o += put_f32le(buf + o, p->kd);
    o += put_f32le(buf + o, p->kff);
    o += put_f32le(buf + o, p->out_min);
    o += put_f32le(buf + o, p->out_max);
    ControlV.n = o; // == PID_LOG_HEADER_LEN
}

void protocore_control_pid_log_record(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = ControlV.pid_log_record_args.buf;
    embed_word cap = ControlV.pid_log_record_args.cap;
    float setpoint = ControlV.pid_log_record_args.setpoint;
    float measurement = ControlV.pid_log_record_args.measurement;
    float output = ControlV.pid_log_record_args.output;
    embed_bool saturated = ControlV.pid_log_record_args.saturated;

    if (!buf || cap < PID_LOG_RECORD_LEN)
    {
        ControlV.n = 0;
        return;
    }
    embed_word o = 0;
    o += put_f32le(buf + o, setpoint);
    o += put_f32le(buf + o, measurement);
    o += put_f32le(buf + o, output);
    o += put_u32le(buf + o, saturated ? PID_LOG_STATUS_SATURATED : 0u);
    ControlV.n = o; // == PID_LOG_RECORD_LEN
}

/** @brief The operands and the outcome. */
ControlVars ControlV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_CONTROL
