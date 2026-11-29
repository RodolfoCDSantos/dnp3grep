/*
 * dnp3grep - DNP3 ladder diagram viewer (ncurses)
 * Inspired by sngrep: https://github.com/irontec/sngrep
 * Copyright (c) 2026 Rodolfo Santos - MIT License
 */
#define _DEFAULT_SOURCE
#include <arpa/inet.h>
#include <curses.h>
#include <pcap.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define RAW_MAX 64
#define STREAM_MAX 4096
#define APP_MAX 65536

typedef struct {
    struct timeval ts;
    int from_master;
    int bad;
    int has_app, has_iin;
    uint8_t fc, acseq, con, uns;
    uint16_t sport, dport, lsrc, ldst, iin;
    uint8_t raw[RAW_MAX];
    size_t rawlen;
    char text[200];
} msg_t;

typedef struct {
    uint8_t *p;
    size_t len, cap;
} buf_t;

typedef struct {
    char master[INET_ADDRSTRLEN];
    char outst[INET_ADDRSTRLEN];
    msg_t *msgs;
    size_t count, cap;
    buf_t stream[2];
    buf_t app[2];
    int app_on[2];
    uint8_t app_seq[2];
    uint8_t first_raw[2][RAW_MAX];
    size_t first_rawlen[2];
} conv_t;

static conv_t *convs;
static size_t nconvs, capconvs;
static int link_type;
static uint16_t dnp3_port = 20000;
static pcap_t *live;
static uint16_t crc_tab[256];

static unsigned u16(const uint8_t *p) { return ((unsigned)p[0] << 8) | p[1]; }
static unsigned u16le(const uint8_t *p) { return ((unsigned)p[1] << 8) | p[0]; }

static void *xrealloc(void *ptr, size_t size) {
    void *n = realloc(ptr, size);
    if (!n) {
        endwin();
        fputs("out of memory\n", stderr);
        exit(1);
    }
    return n;
}

static void crc_init(void) {
    unsigned i, b;

    for (i = 0; i < 256; i++) {
        unsigned c = i;
        for (b = 0; b < 8; b++)
            c = (c & 1) ? (c >> 1) ^ 0xA6BC : c >> 1;
        crc_tab[i] = (uint16_t)c;
    }
}

static int crc_ok(const uint8_t *p, size_t n) {
    uint16_t c = 0;
    size_t i;

    for (i = 0; i < n; i++)
        c = (uint16_t)((c >> 8) ^ crc_tab[(c ^ p[i]) & 0xff]);
    c = (uint16_t)~c;
    return c == u16le(p + n);
}

static void buf_add(buf_t *b, const uint8_t *d, size_t n, size_t max) {
    if (b->len + n > max) {
        b->len = 0;
        if (n > max)
            return;
    }
    if (b->len + n > b->cap) {
        b->cap = (b->len + n) * 2;
        b->p = xrealloc(b->p, b->cap);
    }
    memcpy(b->p + b->len, d, n);
    b->len += n;
}

static void cat(char *out, size_t n, const char *fmt, ...) {
    size_t l = strlen(out);
    va_list ap;

    if (l + 1 >= n)
        return;
    va_start(ap, fmt);
    vsnprintf(out + l, n - l, fmt, ap);
    va_end(ap);
}

static const char *fname(uint8_t c) {
    switch (c) {
    case 0: return "Confirm";
    case 1: return "Read";
    case 2: return "Write";
    case 3: return "Select";
    case 4: return "Operate";
    case 5: return "Direct Operate";
    case 6: return "Direct Operate No Ack";
    case 7: return "Immediate Freeze";
    case 8: return "Immediate Freeze No Ack";
    case 9: return "Freeze and Clear";
    case 10: return "Freeze and Clear No Ack";
    case 11: return "Freeze at Time";
    case 12: return "Freeze at Time No Ack";
    case 13: return "Cold Restart";
    case 14: return "Warm Restart";
    case 15: return "Initialize Data";
    case 16: return "Initialize Application";
    case 17: return "Start Application";
    case 18: return "Stop Application";
    case 19: return "Save Configuration";
    case 20: return "Enable Unsolicited";
    case 21: return "Disable Unsolicited";
    case 22: return "Assign Class";
    case 23: return "Delay Measurement";
    case 24: return "Record Current Time";
    case 25: return "Open File";
    case 26: return "Close File";
    case 27: return "Delete File";
    case 28: return "Get File Info";
    case 29: return "Authenticate File";
    case 30: return "Abort File";
    case 31: return "Activate Config";
    case 32: return "Authentication Request";
    case 33: return "Authentication Error Request";
    case 129: return "Response";
    case 130: return "Unsolicited Response";
    case 131: return "Authentication Response";
    default: return "Unknown";
    }
}

static const char *link_pri(unsigned f) {
    switch (f) {
    case 0: return "Reset Link States";
    case 1: return "Reset User Process";
    case 2: return "Test Link States";
    case 3: return "Confirmed User Data";
    case 4: return "Unconfirmed User Data";
    case 9: return "Request Link Status";
    default: return "Unknown";
    }
}

static const char *link_sec(unsigned f) {
    switch (f) {
    case 0: return "ACK";
    case 1: return "NACK";
    case 11: return "Link Status";
    case 15: return "Link Not Supported";
    default: return "Unknown";
    }
}

static void iin_text(uint16_t iin, char *out, size_t n) {
    static const char *a[8] = {"ALL_STATIONS", "CLASS1_EVENTS", "CLASS2_EVENTS", "CLASS3_EVENTS",
                               "NEED_TIME", "LOCAL_CONTROL", "DEVICE_TROUBLE", "DEVICE_RESTART"};
    static const char *b[8] = {"NO_FUNC_CODE_SUPPORT", "OBJECT_UNKNOWN", "PARAMETER_ERROR",
                               "EVENT_BUFFER_OVERFLOW", "ALREADY_EXECUTING", "CONFIG_CORRUPT", "RSVD1", "RSVD2"};
    int i;

    out[0] = 0;
    for (i = 0; i < 8; i++)
        if ((iin >> 8) & (1u << i))
            cat(out, n, "%s%s", out[0] ? "," : "", a[i]);
    for (i = 0; i < 8; i++)
        if (iin & (1u << i))
            cat(out, n, "%s%s", out[0] ? "," : "", b[i]);
    if (!out[0])
        snprintf(out, n, "none");
}

static void fmt_time(const struct timeval *ts, char *out, size_t n) {
    struct tm tmv;
    char b[16];
    time_t s = ts->tv_sec;

    localtime_r(&s, &tmv);
    strftime(b, sizeof b, "%H:%M:%S", &tmv);
    snprintf(out, n, "%s.%03ld", b, (long)(ts->tv_usec / 1000));
}

static conv_t *find_conv(const char *master, const char *outst) {
    size_t i;
    conv_t *c;

    for (i = 0; i < nconvs; i++)
        if (!strcmp(convs[i].master, master) && !strcmp(convs[i].outst, outst))
            return &convs[i];
    if (nconvs == capconvs) {
        capconvs = capconvs ? capconvs * 2 : 16;
        convs = xrealloc(convs, capconvs * sizeof(*convs));
    }
    c = &convs[nconvs++];
    memset(c, 0, sizeof(*c));
    snprintf(c->master, sizeof c->master, "%s", master);
    snprintf(c->outst, sizeof c->outst, "%s", outst);
    return c;
}

static msg_t *new_msg(conv_t *c, int dir, const struct timeval *ts, uint16_t sport, uint16_t dport,
                      const uint8_t *raw, size_t rawlen) {
    msg_t *m;

    if (c->count == c->cap) {
        c->cap = c->cap ? c->cap * 2 : 64;
        c->msgs = xrealloc(c->msgs, c->cap * sizeof(*c->msgs));
    }
    m = &c->msgs[c->count++];
    memset(m, 0, sizeof(*m));
    m->ts = *ts;
    m->from_master = (dir == 0);
    m->sport = sport;
    m->dport = dport;
    m->rawlen = rawlen < RAW_MAX ? rawlen : RAW_MAX;
    memcpy(m->raw, raw, m->rawlen);
    return m;
}

static void emit_app(conv_t *c, int dir, const struct timeval *ts, uint16_t sport, uint16_t dport,
                     uint16_t lsrc, uint16_t ldst) {
    const uint8_t *a = c->app[dir].p;
    size_t n = c->app[dir].len, o, hl = 2;
    unsigned shown = 0, limit;
    msg_t *m = new_msg(c, dir, ts, sport, dport, c->first_raw[dir], c->first_rawlen[dir]);

    m->lsrc = lsrc;
    m->ldst = ldst;
    if (n < 2) {
        m->bad = 1;
        snprintf(m->text, sizeof m->text, "Truncated application message (%zu bytes)", n);
        return;
    }
    m->has_app = 1;
    m->fc = a[1];
    m->acseq = a[0] & 0x0f;
    m->con = (a[0] >> 5) & 1;
    m->uns = (a[0] >> 4) & 1;
    snprintf(m->text, sizeof m->text, "%s 0x%02x", fname(m->fc), m->fc);
    if (m->fc >= 129 && m->fc <= 131) {
        if (n < 4) {
            m->bad = 1;
            cat(m->text, sizeof m->text, " (truncated)");
            return;
        }
        m->has_iin = 1;
        m->iin = (uint16_t)u16(a + 2);
        hl = 4;
        cat(m->text, sizeof m->text, " IIN=%04x", m->iin);
        if (m->iin & 0x0007)
            m->bad = 1;
    }
    o = hl;
    limit = (m->fc == 1) ? 6 : 1;
    while (o + 3 <= n && shown < limit) {
        unsigned g = a[o], v = a[o + 1], q = a[o + 2], rs = 0;

        o += 3;
        cat(m->text, sizeof m->text, " g%uv%u", g, v);
        shown++;
        switch (q & 0x0f) {
        case 0: rs = 2; break;
        case 1: rs = 4; break;
        case 2: rs = 8; break;
        case 3: rs = 2; break;
        case 4: rs = 4; break;
        case 5: rs = 8; break;
        case 6: rs = 0; break;
        case 7: rs = 1; break;
        case 8: rs = 2; break;
        case 9: rs = 4; break;
        default: rs = 0; limit = 0; break;
        }
        if (o + rs > n)
            break;
        if ((q & 0x0f) == 0)
            cat(m->text, sizeof m->text, " [%u-%u]", a[o], a[o + 1]);
        else if ((q & 0x0f) == 1)
            cat(m->text, sizeof m->text, " [%u-%u]", u16le(a + o), u16le(a + o + 2));
        else if ((q & 0x0f) == 7)
            cat(m->text, sizeof m->text, " n=%u", a[o]);
        else if ((q & 0x0f) == 8)
            cat(m->text, sizeof m->text, " n=%u", u16le(a + o));
        if (m->fc != 1)
            break;
        if ((q & 0xf0) != 0 || (q & 0x0f) == 0x0b)
            break;
        o += rs;
    }
    if (m->fc != 1 && o < n && m->has_app && n > hl + 3)
        cat(m->text, sizeof m->text, " ...");
    if (m->con)
        cat(m->text, sizeof m->text, " [CON]");
    if (m->uns)
        cat(m->text, sizeof m->text, " [UNS]");
}

static void emit_note(conv_t *c, int dir, const struct timeval *ts, uint16_t sport, uint16_t dport,
                      uint16_t lsrc, uint16_t ldst, int bad, const uint8_t *raw, size_t rawlen,
                      const char *fmt, ...) {
    msg_t *m = new_msg(c, dir, ts, sport, dport, raw, rawlen);
    va_list ap;

    m->lsrc = lsrc;
    m->ldst = ldst;
    m->bad = bad;
    va_start(ap, fmt);
    vsnprintf(m->text, sizeof m->text, fmt, ap);
    va_end(ap);
}

static void process_frame(conv_t *c, int dir, const uint8_t *f, size_t flen, const struct timeval *ts,
                          uint16_t sport, uint16_t dport) {
    uint8_t ud[256];
    unsigned ctrl = f[3], prm = (ctrl >> 6) & 1, lf = ctrl & 0x0f;
    unsigned dst = u16le(f + 4), src = u16le(f + 6);
    size_t dl = (size_t)f[2] - 5, pos = 10, got = 0;

    while (got < dl) {
        size_t blk = dl - got < 16 ? dl - got : 16;

        if (!crc_ok(f + pos, blk)) {
            emit_note(c, dir, ts, sport, dport, (uint16_t)src, (uint16_t)dst, 1, f, flen,
                      "Link frame: DATA CRC error (%zu bytes)", flen);
            c->app_on[dir] = 0;
            c->app[dir].len = 0;
            return;
        }
        memcpy(ud + got, f + pos, blk);
        got += blk;
        pos += blk + 2;
    }

    if (prm && (lf == 3 || lf == 4) && dl >= 1) {
        unsigned th = ud[0], fir = (th >> 6) & 1, fin = (th >> 7) & 1, seq = th & 0x3f;

        if (fir) {
            c->app[dir].len = 0;
            c->app_on[dir] = 1;
            memcpy(c->first_raw[dir], f, flen < RAW_MAX ? flen : RAW_MAX);
            c->first_rawlen[dir] = flen < RAW_MAX ? flen : RAW_MAX;
        } else if (!c->app_on[dir]) {
            emit_note(c, dir, ts, sport, dport, (uint16_t)src, (uint16_t)dst, 1, f, flen,
                      "Transport segment without FIR (seq=%u)", seq);
            return;
        } else if (seq != ((c->app_seq[dir] + 1u) & 0x3f)) {
            emit_note(c, dir, ts, sport, dport, (uint16_t)src, (uint16_t)dst, 1, f, flen,
                      "Transport sequence error (got %u, expected %u)", seq, (c->app_seq[dir] + 1u) & 0x3f);
            c->app_on[dir] = 0;
            c->app[dir].len = 0;
            return;
        }
        c->app_seq[dir] = (uint8_t)seq;
        buf_add(&c->app[dir], ud + 1, dl - 1, APP_MAX);
        if (fin) {
            emit_app(c, dir, ts, sport, dport, (uint16_t)src, (uint16_t)dst);
            c->app_on[dir] = 0;
            c->app[dir].len = 0;
        }
        return;
    }
    emit_note(c, dir, ts, sport, dport, (uint16_t)src, (uint16_t)dst, 0, f, flen, "Link: %s (%u)%s",
              prm ? link_pri(lf) : link_sec(lf), lf, prm ? "" : " [secondary]");
}

static void feed_stream(conv_t *c, int dir, const uint8_t *d, size_t n, const struct timeval *ts,
                        uint16_t sport, uint16_t dport) {
    buf_t *s = &c->stream[dir];
    size_t pos = 0;

    buf_add(s, d, n, STREAM_MAX);
    while (s->len - pos >= 10) {
        const uint8_t *f = s->p + pos;
        size_t dl, flen;

        if (f[0] != 0x05 || f[1] != 0x64) {
            pos++;
            continue;
        }
        if (f[2] < 5 || !crc_ok(f, 8)) {
            emit_note(c, dir, ts, sport, dport, (uint16_t)u16le(f + 6), (uint16_t)u16le(f + 4), 1, f, 10,
                      "Link header CRC/length error");
            pos += 2;
            continue;
        }
        dl = (size_t)f[2] - 5;
        flen = 10 + dl + 2 * ((dl + 15) / 16);
        if (s->len - pos < flen)
            break;
        process_frame(c, dir, f, flen, ts, sport, dport);
        f = s->p + pos;
        pos += flen;
    }
    if (pos) {
        memmove(s->p, s->p + pos, s->len - pos);
        s->len -= pos;
    }
}

static void handle_packet(const struct pcap_pkthdr *h, const uint8_t *pkt) {
    size_t cap = h->caplen, off, ihl, t, thl, start, end;
    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
    uint16_t sport, dport;
    int dir;
    conv_t *c;

    switch (link_type) {
    case DLT_EN10MB: {
        unsigned et;
        if (cap < 14)
            return;
        et = u16(pkt + 12);
        off = 14;
        if (et == 0x8100 && cap >= 18) {
            et = u16(pkt + 16);
            off = 18;
        }
        if (et != 0x0800)
            return;
        break;
    }
    case DLT_LINUX_SLL:
        if (cap < 16 || u16(pkt + 14) != 0x0800)
            return;
        off = 16;
        break;
    case DLT_RAW:
        off = 0;
        break;
    default:
        return;
    }

    if (cap < off + 20 || (pkt[off] >> 4) != 4 || pkt[off + 9] != 6)
        return;
    ihl = (size_t)(pkt[off] & 0x0f) * 4;
    t = off + ihl;
    if (ihl < 20 || cap < t + 20)
        return;
    thl = (size_t)(pkt[t + 12] >> 4) * 4;
    start = t + thl;
    end = off + u16(pkt + off + 2);
    if (end > cap)
        end = cap;
    if (thl < 20 || start >= end)
        return;

    sport = (uint16_t)u16(pkt + t);
    dport = (uint16_t)u16(pkt + t + 2);
    if (dport == dnp3_port)
        dir = 0;
    else if (sport == dnp3_port)
        dir = 1;
    else
        return;

    inet_ntop(AF_INET, pkt + off + 12, src, sizeof src);
    inet_ntop(AF_INET, pkt + off + 16, dst, sizeof dst);
    c = dir == 0 ? find_conv(src, dst) : find_conv(dst, src);
    feed_stream(c, dir, pkt + start, end - start, &h->ts, sport, dport);
}

static void pcap_cb(u_char *user, const struct pcap_pkthdr *h, const u_char *p) {
    (void)user;
    handle_packet(h, p);
}

static void poll_live(void) {
    if (live)
        pcap_dispatch(live, -1, pcap_cb, NULL);
}

static void draw_title(const char *text) {
    attron(COLOR_PAIR(2) | A_BOLD);
    mvhline(0, 0, ' ', COLS);
    mvprintw(0, 0, "%s", text);
    attroff(COLOR_PAIR(2) | A_BOLD);
}

static void draw_list(size_t sel) {
    int rows = LINES - 6, i;
    size_t top;

    if (rows < 1)
        rows = 1;
    top = sel >= (size_t)rows ? sel - (size_t)rows + 1 : 0;
    erase();
    draw_title(" DNP3GREP - A fast command line ladder diagram for DNP3 traffic");

    attron(COLOR_PAIR(5));
    mvhline(2, 0, ' ', COLS);
    mvprintw(2, 2, "%-4s %-17s %-17s %-8s %s", "#", "Master", "Outstation", "Msgs", "First seen");
    attroff(COLOR_PAIR(5));

    for (i = 0; i < rows && top + (size_t)i < nconvs; i++) {
        conv_t *c = &convs[top + (size_t)i];
        char tb[32];

        fmt_time(&c->msgs[0].ts, tb, sizeof tb);
        if (top + (size_t)i == sel) {
            attron(A_REVERSE);
            mvhline(3 + i, 0, ' ', COLS);
        }
        mvprintw(3 + i, 0, " %-4zu %-17s %-17s %-8zu %s", top + (size_t)i + 1, c->master, c->outst, c->count, tb);
        attroff(A_REVERSE);
    }
    if (!nconvs)
        mvprintw(4, 2, "No DNP3 traffic found yet.");

    attron(COLOR_PAIR(2));
    mvhline(LINES - 1, 0, ' ', COLS);
    mvprintw(LINES - 1, 0, " Up/Down = select | Enter = ladder diagram | q = quit");
    attroff(COLOR_PAIR(2));
    refresh();
}

static void ladder(size_t ci) {
    size_t sel = 0, top = 0;
    int detail = 0;

    for (;;) {
        conv_t *c;
        int lx = 18, rx = COLS - 8, rows, i, k;
        char tb[32], status[400];
        msg_t *cur = NULL;

        poll_live();
        c = &convs[ci];
        if (rx < lx + 30)
            rx = lx + 30;
        rows = (LINES - 9) / 2;
        if (rows < 1)
            rows = 1;
        if (c->count && sel >= c->count)
            sel = c->count - 1;
        if (sel < top)
            top = sel;
        if (sel >= top + (size_t)rows)
            top = sel - (size_t)rows + 1;

        erase();
        {
            char title[256];
            snprintf(title, sizeof title, " DNP3GREP - A fast command line ladder diagram for DNP3 traffic (%zu messages)%s",
                     c->count, live ? " (live)" : "");
            draw_title(title);
        }

        attron(COLOR_PAIR(5));
        mvhline(2, 0, ' ', COLS);
        mvprintw(2, 2, "TIMESTAMP");
        mvprintw(2, lx + 2, "MESSAGES");
        attroff(COLOR_PAIR(5));

        attron(COLOR_PAIR(4) | A_BOLD);
        mvprintw(3, lx - 6, "%-13s", c->master);
        mvprintw(3, rx - 7, "%-13s", c->outst);
        attroff(COLOR_PAIR(4) | A_BOLD);

        mvvline(4, lx, '|', LINES - 7);
        mvvline(4, rx, '|', LINES - 7);

        for (i = 0; i < rows && top + (size_t)i < c->count; i++) {
            msg_t *m = &c->msgs[top + (size_t)i];
            int r = 5 + i * 2, pair, w = rx - lx - 4;

            pair = m->bad ? 3 : (m->from_master ? 1 : 2);
            fmt_time(&m->ts, tb, sizeof tb);

            attron(COLOR_PAIR(2));
            mvprintw(r + 1, 0, "%s", tb);
            attroff(COLOR_PAIR(2));

            if (top + (size_t)i == sel)
                attron(A_REVERSE);
            attron(COLOR_PAIR(pair) | A_BOLD);
            mvprintw(r, lx + 2, "%.*s", w, m->text);
            attroff(COLOR_PAIR(pair) | A_BOLD);
            attroff(A_REVERSE);

            attron(COLOR_PAIR(pair) | A_BOLD);
            mvhline(r + 1, lx + 1, '-', rx - lx - 1);
            if (m->from_master)
                mvaddch(r + 1, rx - 1, '>');
            else
                mvaddch(r + 1, lx + 1, '<');
            attroff(COLOR_PAIR(pair) | A_BOLD);
        }

        if (c->count)
            cur = &c->msgs[sel];
        if (cur) {
            long ms = -1;
            size_t j;

            if (cur->has_app && !cur->from_master && cur->fc == 129)
                for (j = sel; j-- > 0;)
                    if (c->msgs[j].from_master && c->msgs[j].has_app && c->msgs[j].fc != 0 &&
                        c->msgs[j].acseq == cur->acseq) {
                        ms = (cur->ts.tv_sec - c->msgs[j].ts.tv_sec) * 1000L +
                             (cur->ts.tv_usec - c->msgs[j].ts.tv_usec) / 1000L;
                        break;
                    }
            fmt_time(&cur->ts, tb, sizeof tb);
            snprintf(status, sizeof status, "%s - %s:%u -> %s:%u  link %u->%u",
                     tb, cur->from_master ? c->master : c->outst, cur->sport,
                     cur->from_master ? c->outst : c->master, cur->dport, cur->lsrc, cur->ldst);
            if (cur->has_app)
                cat(status, sizeof status, "  seq=%u", cur->acseq);
            if (ms >= 0)
                cat(status, sizeof status, "  latency=%ld ms", ms);
            if (cur->has_iin) {
                char it[200];

                iin_text(cur->iin, it, sizeof it);
                cat(status, sizeof status, "  IIN: %s", it);
            }
            if (detail) {
                char hx[3 * RAW_MAX + 8];
                size_t b, p = 0;

                for (b = 0; b < cur->rawlen; b++)
                    p += (size_t)snprintf(hx + p, sizeof hx - p, "%02x ", cur->raw[b]);
                hx[p] = 0;
                mvprintw(LINES - 4, 0, " raw: %.*s", COLS - 7, hx);
            }
        } else {
            snprintf(status, sizeof status, "No messages");
        }

        {
            int pad = (COLS - (int)strlen(status)) / 2;
            if (pad < 0)
                pad = 0;
            attron(COLOR_PAIR(2));
            mvprintw(LINES - 3, pad, "%.*s", COLS - pad, status);
            attroff(COLOR_PAIR(2));
        }

        attron(COLOR_PAIR(2));
        mvhline(LINES - 1, 0, ' ', COLS);
        {
            const char *help = "Up/Down = select | PgUp/PgDn = scroll | Enter = raw hex | q = back";
            int pad = (COLS - (int)strlen(help)) / 2;
            if (pad < 0)
                pad = 0;
            mvprintw(LINES - 1, pad, "%s", help);
        }
        attroff(COLOR_PAIR(2));
        refresh();

        k = getch();
        if (k == ERR)
            continue;
        if (k == 'q' || k == 27)
            return;
        if ((k == KEY_UP || k == 'k') && sel > 0)
            sel--;
        else if ((k == KEY_DOWN || k == 'j') && sel + 1 < c->count)
            sel++;
        else if (k == KEY_PPAGE)
            sel = sel > (size_t)rows ? sel - (size_t)rows : 0;
        else if (k == KEY_NPAGE && c->count)
            sel = (sel + (size_t)rows < c->count) ? sel + (size_t)rows : c->count - 1;
        else if (k == 10 || k == KEY_ENTER)
            detail = !detail;
    }
}

static void run_ui(void) {
    size_t sel = 0;

    initscr();
    cbreak();
    noecho();
    keypad(stdscr, TRUE);
    curs_set(0);
    if (has_colors()) {
        start_color();
        use_default_colors();
        init_pair(1, COLOR_CYAN, -1);
        init_pair(2, COLOR_YELLOW, -1);
        init_pair(3, COLOR_RED, -1);
        init_pair(4, COLOR_CYAN, -1);
        init_pair(5, COLOR_BLACK, COLOR_YELLOW);
    }
    timeout(live ? 150 : -1);

    for (;;) {
        int k;

        poll_live();
        if (nconvs && sel >= nconvs)
            sel = nconvs - 1;
        draw_list(sel);
        k = getch();
        if (k == ERR)
            continue;
        if (k == 'q' || k == 27)
            break;
        if ((k == KEY_UP || k == 'k') && sel > 0)
            sel--;
        else if ((k == KEY_DOWN || k == 'j') && sel + 1 < nconvs)
            sel++;
        else if ((k == 10 || k == KEY_ENTER || k == ' ') && nconvs)
            ladder(sel);
    }
    endwin();
}

static void dump_text(void) {
    size_t i, j;

    for (i = 0; i < nconvs; i++) {
        conv_t *c = &convs[i];

        printf("== %s (master) <-> %s (outstation): %zu messages\n", c->master, c->outst, c->count);
        for (j = 0; j < c->count; j++) {
            msg_t *m = &c->msgs[j];
            char tb[32];

            fmt_time(&m->ts, tb, sizeof tb);
            printf("%s %s %u->%u %s%s\n", tb, m->from_master ? "M>O" : "O>M", m->lsrc, m->ldst, m->text,
                   m->bad ? "  <!>" : "");
        }
    }
}

static void usage(const char *prog) {
    fprintf(stderr, "Usage: %s -r <file.pcap> | -i <interface> [-p port] [-f bpf-filter] [-d]\n", prog);
    fprintf(stderr, "  -d  print decoded messages as text instead of opening the interface (PCAP only)\n");
}

int main(int argc, char **argv) {
    const char *iface = NULL, *file = NULL, *filter = NULL;
    char fbuf[64], err[PCAP_ERRBUF_SIZE];
    struct bpf_program prog;
    pcap_t *h;
    int o, dump = 0;

    while ((o = getopt(argc, argv, "i:r:f:p:dh")) != -1) {
        switch (o) {
        case 'i': iface = optarg; break;
        case 'r': file = optarg; break;
        case 'f': filter = optarg; break;
        case 'p': dnp3_port = (uint16_t)atoi(optarg); break;
        case 'd': dump = 1; break;
        default: usage(argv[0]); return o == 'h' ? 0 : 1;
        }
    }
    if (!iface == !file || (dump && !file)) {
        usage(argv[0]);
        return 1;
    }
    if (!filter) {
        snprintf(fbuf, sizeof fbuf, "tcp port %u", dnp3_port);
        filter = fbuf;
    }
    crc_init();

    if (file) {
        h = pcap_open_offline(file, err);
    } else {
        h = pcap_create(iface, err);
        if (h) {
            pcap_set_snaplen(h, 65535);
            pcap_set_promisc(h, 1);
            pcap_set_timeout(h, 100);
            if (pcap_activate(h) < 0) {
                fprintf(stderr, "Cannot activate %s: %s\n", iface, pcap_geterr(h));
                pcap_close(h);
                return 1;
            }
            pcap_setnonblock(h, 1, err);
        }
    }
    if (!h) {
        fprintf(stderr, "pcap error: %s\n", err);
        return 1;
    }
    if (pcap_compile(h, &prog, filter, 1, PCAP_NETMASK_UNKNOWN) < 0 || pcap_setfilter(h, &prog) < 0) {
        fprintf(stderr, "Invalid filter: %s\n", pcap_geterr(h));
        pcap_close(h);
        return 1;
    }
    pcap_freecode(&prog);
    link_type = pcap_datalink(h);

    if (file) {
        struct pcap_pkthdr *hdr;
        const u_char *data;

        while (pcap_next_ex(h, &hdr, &data) == 1)
            handle_packet(hdr, data);
        pcap_close(h);
    } else {
        live = h;
    }

    if (dump) {
        dump_text();
        return 0;
    }
    run_ui();
    if (live)
        pcap_close(live);
    return 0;
}
