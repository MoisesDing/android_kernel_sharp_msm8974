/*
 * Clean native Android Sensors HAL (SENSORS_DEVICE_API_VERSION_1_3)
 * for Sharp AQUOS PHONE Xx mini 303SH (PA23 / MSM8974):
 *  - Accelerometer, Gyroscope, Magnetometer: InvenSense MPU9150 (shmds sysfs)
 *  - Proximity: Sharp GP2AP030 (/dev/proximity_dev + input "proximity")
 *  - Ambient Light: Sharp shdisp optical sensor (/dev/shdisp SHDISP_IOCTL_GET_LUX)
 */
#define LOG_TAG "PA23Sensors"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>
#include <linux/input.h>
#include <android/log.h>
#include <hardware/hardware.h>
#include <hardware/sensors.h>

#define ALOGI(...) __android_log_print(ANDROID_LOG_INFO,  LOG_TAG, __VA_ARGS__)
#define ALOGW(...) __android_log_print(ANDROID_LOG_WARN,  LOG_TAG, __VA_ARGS__)
#define ALOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

#define MPU_SYSFS "/sys/bus/i2c/devices/12-0068/invensense/mpu"
#define PROX_DEV  "/dev/proximity_dev"
#define SHDISP_DEV "/dev/shdisp"

/* Sharp GP2AP030 proximity ioctls (include/sharp/proximity.h) */
#define GP2AP030IO             0xA2
#define ECS_IOCTL_ENABLE       _IO(GP2AP030IO, 0x01)
#define ECS_IOCTL_DISABLE      _IO(GP2AP030IO, 0x02)
#define ECS_IOCTL_GET_VO_DATA  _IOR(GP2AP030IO, 0x04, char)

/* Sharp shdisp photo sensor ioctls (include/sharp/shdisp_kerl.h) */
#define SHDISP_IOC_MAGIC 's'
struct shdisp_photo_sensor_val {
    unsigned short value;
    unsigned long  lux;
    int mode;
    int result;
};
struct shdisp_photo_sensor_power_ctl {
    int type;
    int power;
};
#define SHDISP_IOCTL_GET_LUX              _IOWR(SHDISP_IOC_MAGIC, 5, struct shdisp_photo_sensor_val)
#define SHDISP_IOCTL_PHOTO_SENSOR_POW_CTL _IOW(SHDISP_IOC_MAGIC,  8, struct shdisp_photo_sensor_power_ctl)
#define SHDISP_PHOTO_SENSOR_TYPE_APP      0
#define SHDISP_PHOTO_SENSOR_DISABLE       0
#define SHDISP_PHOTO_SENSOR_ENABLE        1
#define SHDISP_LUX_MODE_LOW               0

enum {
    ID_ACCEL   = 0,
    ID_GYRO    = 1,
    ID_MAG     = 2,
    ID_PROX    = 3,
    ID_LIGHT   = 4,
    NUM_SENSORS = 5
};

#define HANDLE_ACCEL 1
#define HANDLE_GYRO  2
#define HANDLE_MAG   3
#define HANDLE_PROX  4
#define HANDLE_LIGHT 5

static const struct sensor_t sSensorList[NUM_SENSORS] = {
    {
        .name       = "MPU9150 3-axis Accelerometer",
        .vendor     = "InvenSense",
        .version    = 1,
        .handle     = HANDLE_ACCEL,
        .type       = SENSOR_TYPE_ACCELEROMETER,
        .maxRange   = 19.6133f,          /* +/- 2g */
        .resolution = 0.00059855f,       /* 2g / 32768 */
        .power      = 0.5f,
        .minDelay   = 10000,             /* 100 Hz max */
        .fifoReservedEventCount = 0,
        .fifoMaxEventCount      = 0,
        .stringType = SENSOR_STRING_TYPE_ACCELEROMETER,
        .requiredPermission = "",
        .maxDelay   = 200000,
        .flags      = SENSOR_FLAG_CONTINUOUS_MODE,
    },
    {
        .name       = "MPU9150 3-axis Gyroscope",
        .vendor     = "InvenSense",
        .version    = 1,
        .handle     = HANDLE_GYRO,
        .type       = SENSOR_TYPE_GYROSCOPE,
        .maxRange   = 34.906585f,        /* +/- 2000 dps */
        .resolution = 0.00106526f,
        .power      = 3.6f,
        .minDelay   = 10000,
        .fifoReservedEventCount = 0,
        .fifoMaxEventCount      = 0,
        .stringType = SENSOR_STRING_TYPE_GYROSCOPE,
        .requiredPermission = "",
        .maxDelay   = 200000,
        .flags      = SENSOR_FLAG_CONTINUOUS_MODE,
    },
    {
        .name       = "MPU9150 AK8975 Magnetometer",
        .vendor     = "Asahi Kasei / InvenSense",
        .version    = 1,
        .handle     = HANDLE_MAG,
        .type       = SENSOR_TYPE_MAGNETIC_FIELD,
        .maxRange   = 1228.8f,           /* +/- 1200 uT */
        .resolution = 0.3f,
        .power      = 0.35f,
        .minDelay   = 20000,             /* 50 Hz max */
        .fifoReservedEventCount = 0,
        .fifoMaxEventCount      = 0,
        .stringType = SENSOR_STRING_TYPE_MAGNETIC_FIELD,
        .requiredPermission = "",
        .maxDelay   = 200000,
        .flags      = SENSOR_FLAG_CONTINUOUS_MODE,
    },
    {
        .name       = "GP2AP030 Proximity Sensor",
        .vendor     = "Sharp",
        .version    = 1,
        .handle     = HANDLE_PROX,
        .type       = SENSOR_TYPE_PROXIMITY,
        .maxRange   = 5.0f,
        .resolution = 5.0f,
        .power      = 0.75f,
        .minDelay   = 0,
        .fifoReservedEventCount = 0,
        .fifoMaxEventCount      = 0,
        .stringType = SENSOR_STRING_TYPE_PROXIMITY,
        .requiredPermission = "",
        .maxDelay   = 0,
        .flags      = SENSOR_FLAG_ON_CHANGE_MODE | SENSOR_FLAG_WAKE_UP,
    },
    {
        .name       = "SHDISP Ambient Light Sensor",
        .vendor     = "Sharp",
        .version    = 1,
        .handle     = HANDLE_LIGHT,
        .type       = SENSOR_TYPE_LIGHT,
        .maxRange   = 40000.0f,
        .resolution = 1.0f,
        .power      = 0.2f,
        .minDelay   = 0,
        .fifoReservedEventCount = 0,
        .fifoMaxEventCount      = 0,
        .stringType = SENSOR_STRING_TYPE_LIGHT,
        .requiredPermission = "",
        .maxDelay   = 0,
        .flags      = SENSOR_FLAG_ON_CHANGE_MODE,
    },
};

typedef struct {
    struct sensors_poll_device_1 device;
    pthread_mutex_t lock;
    pthread_cond_t  cond;
    int enabled[NUM_SENSORS];
    int64_t delay_ns[NUM_SENSORS];
    int64_t last_ns[NUM_SENSORS];
    int flush_pending[NUM_SENSORS];

    int mpu_present;
    int compass_input_fd;
    int mag_pending_x, mag_pending_y, mag_pending_z;
    int mag_has_sample;
    int prox_fd;
    int prox_input_fd;
    int shdisp_fd;

    float last_prox;
    int prox_sent_initial;
    float last_lux;
    int light_sent_initial;

    /* Orientation matrices read from kernel sysfs (fallback to PA23 POLARITY_1) */
    int8_t accl_mat[9];
    int8_t gyro_mat[9];
    int8_t mag_mat[9];
    float accl_scale;
    float gyro_scale;
} pa23_sensors_ctx_t;

static int64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_BOOTTIME, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static int write_sysfs_str(const char *path, const char *val) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return -errno;
    ssize_t n = write(fd, val, strlen(val));
    int err = (n < 0) ? -errno : 0;
    close(fd);
    return err;
}

static int read_sysfs_str(const char *path, char *buf, size_t len) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -errno;
    ssize_t n = read(fd, buf, len - 1);
    int err = (n < 0) ? -errno : (int)n;
    close(fd);
    if (n >= 0) buf[n] = '\0';
    return err;
}

static void load_matrix(const char *attr, int8_t out[9]) {
    char path[128], buf[128];
    snprintf(path, sizeof(path), "%s/%s", MPU_SYSFS, attr);
    if (read_sysfs_str(path, buf, sizeof(buf)) > 0) {
        int m[9];
        if (sscanf(buf, "%d,%d,%d,%d,%d,%d,%d,%d,%d",
                   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], &m[6], &m[7], &m[8]) == 9) {
            for (int i = 0; i < 9; i++) out[i] = (int8_t)m[i];
        }
    }
}

static void refresh_mpu_scales(pa23_sensors_ctx_t *ctx) {
    char buf[64];
    /* accl_fs prints 2, 4, 8, or 16 (g) */
    if (read_sysfs_str(MPU_SYSFS "/accl_fs", buf, sizeof(buf)) > 0) {
        int g = atoi(buf);
        if (g >= 2 && g <= 16)
            ctx->accl_scale = (float)g * 9.80665f / 32768.0f;
    }
    /* gyro_fs prints 250, 500, 1000, or 2000 (dps) */
    if (read_sysfs_str(MPU_SYSFS "/gyro_fs", buf, sizeof(buf)) > 0) {
        int dps = atoi(buf);
        if (dps >= 250 && dps <= 2000)
            ctx->gyro_scale = ((float)dps * (float)M_PI / 180.0f) / 32768.0f;
    }
}

static int find_input_by_name(const char *target) {
    char path[64], name[80];
    for (int i = 0; i < 16; i++) {
        snprintf(path, sizeof(path), "/dev/input/event%d", i);
        int fd = open(path, O_RDONLY | O_NONBLOCK);
        if (fd < 0) continue;
        memset(name, 0, sizeof(name));
        if (ioctl(fd, EVIOCGNAME(sizeof(name) - 1), name) >= 0) {
            if (strcmp(name, target) == 0) {
                ALOGI("Found input '%s' at %s", target, path);
                return fd;
            }
        }
        close(fd);
    }
    return -1;
}

static int handle_to_idx(int handle) {
    switch (handle) {
        case HANDLE_ACCEL: return ID_ACCEL;
        case HANDLE_GYRO:  return ID_GYRO;
        case HANDLE_MAG:   return ID_MAG;
        case HANDLE_PROX:  return ID_PROX;
        case HANDLE_LIGHT: return ID_LIGHT;
        default: return -1;
    }
}

static void update_mpu_power(pa23_sensors_ctx_t *ctx) {
    if (!ctx->mpu_present) return;
    int any = ctx->enabled[ID_ACCEL] || ctx->enabled[ID_GYRO] || ctx->enabled[ID_MAG];
    /* inv_gyro requires enable=0 before changing sensor enable flags */
    write_sysfs_str(MPU_SYSFS "/enable", "0");
    if (any) {
        write_sysfs_str(MPU_SYSFS "/power_state", "1");
        write_sysfs_str(MPU_SYSFS "/accl_enable", ctx->enabled[ID_ACCEL] ? "1" : "0");
        write_sysfs_str(MPU_SYSFS "/gyro_enable", ctx->enabled[ID_GYRO] ? "1" : "0");
        write_sysfs_str(MPU_SYSFS "/compass_enable", ctx->enabled[ID_MAG] ? "1" : "0");
        if (ctx->enabled[ID_MAG]) {
            write_sysfs_str(MPU_SYSFS "/enable", "1");
        }
        refresh_mpu_scales(ctx);
    } else {
        write_sysfs_str(MPU_SYSFS "/accl_enable", "0");
        write_sysfs_str(MPU_SYSFS "/gyro_enable", "0");
        write_sysfs_str(MPU_SYSFS "/compass_enable", "0");
        write_sysfs_str(MPU_SYSFS "/power_state", "0");
    }
}

static int pa23_activate(struct sensors_poll_device_t *dev, int handle, int enabled) {
    pa23_sensors_ctx_t *ctx = (pa23_sensors_ctx_t *)dev;
    int idx = handle_to_idx(handle);
    if (idx < 0) return -EINVAL;
    enabled = enabled ? 1 : 0;

    pthread_mutex_lock(&ctx->lock);
    if (ctx->enabled[idx] != enabled) {
        ctx->enabled[idx] = enabled;
        ctx->last_ns[idx] = 0;

        if (idx == ID_ACCEL || idx == ID_GYRO || idx == ID_MAG) {
            update_mpu_power(ctx);
        } else if (idx == ID_PROX) {
            if (ctx->prox_fd >= 0) {
                ioctl(ctx->prox_fd, enabled ? ECS_IOCTL_ENABLE : ECS_IOCTL_DISABLE, 0);
            }
            ctx->prox_sent_initial = 0;
        } else if (idx == ID_LIGHT) {
            if (ctx->shdisp_fd >= 0) {
                struct shdisp_photo_sensor_power_ctl ctl;
                ctl.type = SHDISP_PHOTO_SENSOR_TYPE_APP;
                ctl.power = enabled ? SHDISP_PHOTO_SENSOR_ENABLE : SHDISP_PHOTO_SENSOR_DISABLE;
                ioctl(ctx->shdisp_fd, SHDISP_IOCTL_PHOTO_SENSOR_POW_CTL, &ctl);
            }
            ctx->light_sent_initial = 0;
        }
        pthread_cond_broadcast(&ctx->cond);
    }
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

static int pa23_set_delay(struct sensors_poll_device_t *dev, int handle, int64_t ns) {
    pa23_sensors_ctx_t *ctx = (pa23_sensors_ctx_t *)dev;
    int idx = handle_to_idx(handle);
    if (idx < 0) return -EINVAL;
    if (ns < 10000000LL) ns = 10000000LL; /* clamp >= 10ms */
    pthread_mutex_lock(&ctx->lock);
    ctx->delay_ns[idx] = ns;
    pthread_cond_broadcast(&ctx->cond);
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

static int pa23_batch(struct sensors_poll_device_1 *dev, int handle, int flags,
                      int64_t period_ns, int64_t timeout_ns) {
    (void)flags;
    (void)timeout_ns;
    return pa23_set_delay(&dev->v0, handle, period_ns);
}

static int pa23_flush(struct sensors_poll_device_1 *dev, int handle) {
    pa23_sensors_ctx_t *ctx = (pa23_sensors_ctx_t *)dev;
    int idx = handle_to_idx(handle);
    if (idx < 0) return -EINVAL;
    pthread_mutex_lock(&ctx->lock);
    if (!ctx->enabled[idx]) {
        pthread_mutex_unlock(&ctx->lock);
        return -EINVAL;
    }
    ctx->flush_pending[idx]++;
    pthread_cond_broadcast(&ctx->cond);
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

static void apply_mat(const int8_t m[9], float x, float y, float z, float out[3]) {
    out[0] = m[0] * x + m[1] * y + m[2] * z;
    out[1] = m[3] * x + m[4] * y + m[5] * z;
    out[2] = m[6] * x + m[7] * y + m[8] * z;
}

static int read_mpu_vec(const char *attr, int *rx, int *ry, int *rz) {
    char path[128], buf[128];
    long long ts = 0;
    snprintf(path, sizeof(path), "%s/%s", MPU_SYSFS, attr);
    if (read_sysfs_str(path, buf, sizeof(buf)) <= 0) return -1;
    if (sscanf(buf, "%d %d %d %lld", rx, ry, rz, &ts) < 3) return -1;
    return 0;
}

static int pa23_poll(struct sensors_poll_device_t *dev, sensors_event_t *data, int count) {
    pa23_sensors_ctx_t *ctx = (pa23_sensors_ctx_t *)dev;
    int n = 0;

    while (n == 0) {
        pthread_mutex_lock(&ctx->lock);

        /* Emit any pending flush complete meta events first */
        for (int i = 0; i < NUM_SENSORS && n < count; i++) {
            while (ctx->flush_pending[i] > 0 && n < count) {
                memset(&data[n], 0, sizeof(sensors_event_t));
                data[n].version = META_DATA_VERSION;
                data[n].sensor = 0;
                data[n].type = SENSOR_TYPE_META_DATA;
                data[n].timestamp = now_ns();
                data[n].meta_data.what = META_DATA_FLUSH_COMPLETE;
                data[n].meta_data.sensor = sSensorList[i].handle;
                ctx->flush_pending[i]--;
                n++;
            }
        }
        if (n > 0) {
            pthread_mutex_unlock(&ctx->lock);
            return n;
        }

        int any_enabled = 0;
        int64_t now = now_ns();
        int64_t next_wait_ns = 250000000LL; /* default 250ms max sleep */

        /* 1. Accelerometer */
        if (ctx->enabled[ID_ACCEL] && ctx->mpu_present && n < count) {
            any_enabled = 1;
            int64_t dt = now - ctx->last_ns[ID_ACCEL];
            if (dt >= ctx->delay_ns[ID_ACCEL]) {
                int rx, ry, rz;
                if (read_mpu_vec("raw_accl", &rx, &ry, &rz) == 0) {
                    float v[3];
                    apply_mat(ctx->accl_mat, rx * ctx->accl_scale, ry * ctx->accl_scale, rz * ctx->accl_scale, v);
                    memset(&data[n], 0, sizeof(sensors_event_t));
                    data[n].version = sizeof(sensors_event_t);
                    data[n].sensor = HANDLE_ACCEL;
                    data[n].type = SENSOR_TYPE_ACCELEROMETER;
                    data[n].timestamp = now;
                    data[n].acceleration.x = v[0];
                    data[n].acceleration.y = v[1];
                    data[n].acceleration.z = v[2];
                    data[n].acceleration.status = SENSOR_STATUS_ACCURACY_HIGH;
                    n++;
                }
                ctx->last_ns[ID_ACCEL] = now;
            } else if (ctx->delay_ns[ID_ACCEL] - dt < next_wait_ns) {
                next_wait_ns = ctx->delay_ns[ID_ACCEL] - dt;
            }
        }

        /* 2. Gyroscope */
        if (ctx->enabled[ID_GYRO] && ctx->mpu_present && n < count) {
            any_enabled = 1;
            int64_t dt = now - ctx->last_ns[ID_GYRO];
            if (dt >= ctx->delay_ns[ID_GYRO]) {
                int rx, ry, rz;
                if (read_mpu_vec("raw_gyro", &rx, &ry, &rz) == 0) {
                    float v[3];
                    apply_mat(ctx->gyro_mat, rx * ctx->gyro_scale, ry * ctx->gyro_scale, rz * ctx->gyro_scale, v);
                    memset(&data[n], 0, sizeof(sensors_event_t));
                    data[n].version = sizeof(sensors_event_t);
                    data[n].sensor = HANDLE_GYRO;
                    data[n].type = SENSOR_TYPE_GYROSCOPE;
                    data[n].timestamp = now;
                    data[n].gyro.x = v[0];
                    data[n].gyro.y = v[1];
                    data[n].gyro.z = v[2];
                    data[n].gyro.status = SENSOR_STATUS_ACCURACY_HIGH;
                    n++;
                }
                ctx->last_ns[ID_GYRO] = now;
            } else if (ctx->delay_ns[ID_GYRO] - dt < next_wait_ns) {
                next_wait_ns = ctx->delay_ns[ID_GYRO] - dt;
            }
        }

        /* 3. Magnetometer (AK8975 via INV_COMPASS input, 0.3 uT/LSB) */
        if (ctx->enabled[ID_MAG] && ctx->compass_input_fd >= 0 && n < count) {
            any_enabled = 1;
            struct input_event ev;
            while (read(ctx->compass_input_fd, &ev, sizeof(ev)) == (ssize_t)sizeof(ev)) {
                if (ev.type == EV_REL) {
                    if (ev.code == REL_X) ctx->mag_pending_x = ev.value;
                    else if (ev.code == REL_Y) ctx->mag_pending_y = ev.value;
                    else if (ev.code == REL_Z) ctx->mag_pending_z = ev.value;
                } else if (ev.type == EV_SYN && ev.code == SYN_REPORT) {
                    ctx->mag_has_sample = 1;
                }
            }
            int64_t dt = now - ctx->last_ns[ID_MAG];
            int64_t mag_delay = ctx->delay_ns[ID_MAG] < 20000000LL ? 20000000LL : ctx->delay_ns[ID_MAG];
            if (ctx->mag_has_sample && dt >= mag_delay) {
                float v[3];
                apply_mat(ctx->mag_mat, ctx->mag_pending_x * 0.3f,
                          ctx->mag_pending_y * 0.3f, ctx->mag_pending_z * 0.3f, v);
                memset(&data[n], 0, sizeof(sensors_event_t));
                data[n].version = sizeof(sensors_event_t);
                data[n].sensor = HANDLE_MAG;
                data[n].type = SENSOR_TYPE_MAGNETIC_FIELD;
                data[n].timestamp = now;
                data[n].magnetic.x = v[0];
                data[n].magnetic.y = v[1];
                data[n].magnetic.z = v[2];
                data[n].magnetic.status = SENSOR_STATUS_ACCURACY_MEDIUM;
                ctx->mag_has_sample = 0;
                ctx->last_ns[ID_MAG] = now;
                n++;
            } else if (mag_delay < next_wait_ns) {
                next_wait_ns = mag_delay;
            }
        }

        /* 4. Proximity (on-change: check input events + initial ioctl) */
        if (ctx->enabled[ID_PROX] && n < count) {
            any_enabled = 1;
            int got_prox = 0;
            float dist = ctx->last_prox;
            if (!ctx->prox_sent_initial && ctx->prox_fd >= 0) {
                unsigned char vo = 0;
                if (ioctl(ctx->prox_fd, ECS_IOCTL_GET_VO_DATA, &vo) == 0) {
                    dist = (vo != 0) ? 0.0f : 5.0f;
                } else {
                    dist = 5.0f;
                }
                got_prox = 1;
                ctx->prox_sent_initial = 1;
            }
            if (ctx->prox_input_fd >= 0) {
                struct input_event ev;
                while (read(ctx->prox_input_fd, &ev, sizeof(ev)) == (ssize_t)sizeof(ev)) {
                    if (ev.type == EV_ABS && ev.code == ABS_DISTANCE) {
                        dist = (ev.value == 0) ? 0.0f : 5.0f;
                        got_prox = 1;
                    }
                }
            }
            if (got_prox) {
                ctx->last_prox = dist;
                memset(&data[n], 0, sizeof(sensors_event_t));
                data[n].version = sizeof(sensors_event_t);
                data[n].sensor = HANDLE_PROX;
                data[n].type = SENSOR_TYPE_PROXIMITY;
                data[n].timestamp = now;
                data[n].distance = dist;
                n++;
            }
            if (100000000LL < next_wait_ns) next_wait_ns = 100000000LL;
        }

        /* 5. Ambient Light (on-change via /dev/shdisp SHDISP_IOCTL_GET_LUX) */
        if (ctx->enabled[ID_LIGHT] && ctx->shdisp_fd >= 0 && n < count) {
            any_enabled = 1;
            int64_t dt = now - ctx->last_ns[ID_LIGHT];
            if (!ctx->light_sent_initial || dt >= 250000000LL) {
                struct shdisp_photo_sensor_val val;
                memset(&val, 0, sizeof(val));
                val.mode = SHDISP_LUX_MODE_LOW;
                if (ioctl(ctx->shdisp_fd, SHDISP_IOCTL_GET_LUX, &val) == 0 && val.result == 0) {
                    float lux = (float)val.lux;
                    if (!ctx->light_sent_initial || fabsf(lux - ctx->last_lux) >= 1.0f) {
                        ctx->last_lux = lux;
                        ctx->light_sent_initial = 1;
                        memset(&data[n], 0, sizeof(sensors_event_t));
                        data[n].version = sizeof(sensors_event_t);
                        data[n].sensor = HANDLE_LIGHT;
                        data[n].type = SENSOR_TYPE_LIGHT;
                        data[n].timestamp = now;
                        data[n].light = lux;
                        n++;
                    }
                }
                ctx->last_ns[ID_LIGHT] = now;
            }
            if (250000000LL < next_wait_ns) next_wait_ns = 250000000LL;
        }

        if (n > 0) {
            pthread_mutex_unlock(&ctx->lock);
            return n;
        }

        if (!any_enabled) {
            pthread_cond_wait(&ctx->cond, &ctx->lock);
        } else {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            int64_t nsec = ts.tv_nsec + next_wait_ns;
            ts.tv_sec += nsec / 1000000000LL;
            ts.tv_nsec = nsec % 1000000000LL;
            pthread_cond_timedwait(&ctx->cond, &ctx->lock, &ts);
        }
        pthread_mutex_unlock(&ctx->lock);
    }
    return n;
}

static int pa23_close(struct hw_device_t *dev) {
    pa23_sensors_ctx_t *ctx = (pa23_sensors_ctx_t *)dev;
    if (ctx) {
        if (ctx->compass_input_fd >= 0) close(ctx->compass_input_fd);
        if (ctx->prox_fd >= 0) close(ctx->prox_fd);
        if (ctx->prox_input_fd >= 0) close(ctx->prox_input_fd);
        if (ctx->shdisp_fd >= 0) close(ctx->shdisp_fd);
        pthread_cond_destroy(&ctx->cond);
        pthread_mutex_destroy(&ctx->lock);
        free(ctx);
    }
    return 0;
}

static int pa23_open_sensors(const struct hw_module_t *module, const char *id,
                             struct hw_device_t **device) {
    (void)id;
    pa23_sensors_ctx_t *ctx = calloc(1, sizeof(pa23_sensors_ctx_t));
    if (!ctx) return -ENOMEM;

    pthread_mutex_init(&ctx->lock, NULL);
    pthread_cond_init(&ctx->cond, NULL);
    for (int i = 0; i < NUM_SENSORS; i++) ctx->delay_ns[i] = 66667000LL; /* 15Hz default */

    /* PA23 CONFIG_SHMDS_POLARITY_1 defaults */
    static const int8_t def_orient[9] = { -1, 0, 0,  0, 1, 0,  0, 0, -1 };
    static const int8_t def_mag[9]    = {  0,-1, 0,  1, 0, 0,  0, 0,  1 };
    memcpy(ctx->accl_mat, def_orient, 9);
    memcpy(ctx->gyro_mat, def_orient, 9);
    memcpy(ctx->mag_mat,  def_mag, 9);
    ctx->accl_scale = 2.0f * 9.80665f / 32768.0f;
    ctx->gyro_scale = (2000.0f * (float)M_PI / 180.0f) / 32768.0f;

    ctx->mpu_present = (access(MPU_SYSFS "/raw_accl", F_OK) == 0);
    if (ctx->mpu_present) {
        load_matrix("accl_matrix", ctx->accl_mat);
        load_matrix("gyro_matrix", ctx->gyro_mat);
        load_matrix("compass_matrix", ctx->mag_mat);
        refresh_mpu_scales(ctx);
    }
    ctx->compass_input_fd = find_input_by_name("INV_COMPASS");
    ctx->prox_fd = open(PROX_DEV, O_RDWR);
    ctx->prox_input_fd = find_input_by_name("proximity");
    ctx->shdisp_fd = open(SHDISP_DEV, O_RDWR);
    ctx->last_prox = 5.0f;

    ALOGI("PA23 Sensors HAL opened: mpu=%d mag_in=%d prox_fd=%d prox_in=%d shdisp_fd=%d",
          ctx->mpu_present, ctx->compass_input_fd, ctx->prox_fd, ctx->prox_input_fd, ctx->shdisp_fd);

    ctx->device.common.tag     = HARDWARE_DEVICE_TAG;
    ctx->device.common.version = SENSORS_DEVICE_API_VERSION_1_3;
    ctx->device.common.module  = (struct hw_module_t *)module;
    ctx->device.common.close   = pa23_close;
    ctx->device.activate       = pa23_activate;
    ctx->device.setDelay       = pa23_set_delay;
    ctx->device.poll           = pa23_poll;
    ctx->device.batch          = pa23_batch;
    ctx->device.flush          = pa23_flush;

    *device = &ctx->device.common;
    return 0;
}

static int pa23_get_sensors_list(struct sensors_module_t *module,
                                 struct sensor_t const **list) {
    (void)module;
    *list = sSensorList;
    return NUM_SENSORS;
}

static struct hw_module_methods_t pa23_sensors_methods = {
    .open = pa23_open_sensors,
};

struct sensors_module_t HAL_MODULE_INFO_SYM = {
    .common = {
        .tag                = HARDWARE_MODULE_TAG,
        .module_api_version = SENSORS_MODULE_API_VERSION_0_1,
        .hal_api_version    = HARDWARE_HAL_API_VERSION,
        .id                 = SENSORS_HARDWARE_MODULE_ID,
        .name               = "Sharp 303SH (PA23) Sensors HAL",
        .author             = "PA23 Bring-up",
        .methods            = &pa23_sensors_methods,
    },
    .get_sensors_list = pa23_get_sensors_list,
};
