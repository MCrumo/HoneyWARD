// SPDX-License-Identifier: GPL-2.0
/*
 * Emulated board temperature sensor for the Digi Connect EZ 4 WS on QEMU virt.
 *
 * The real board has an ON Semi NCT1008 (LM90 family) at I2C address 0x4d,
 * driven by lm90 and seen as /sys/class/hwmon/hwmon0 with name "nct1008".
 * The firmware's /etc/runt/update.d/system reads hwmon0/temp1_input for the
 * "Temperature" line of "show system". QEMU virt has no I2C bus and no such
 * chip, so this registers a hwmon device with the same name and the two
 * channels of the chip: temp1 (local, 1 degree steps) and temp2 (remote
 * diode, 0.25 degree steps), in millidegrees. The values drift slowly
 * around a plausible enclosure temperature instead of staying constant.
 * The centre is chosen at boot between 37 and 45 degrees, most often near
 * 41 (triangular distribution), so that several emulated units deployed
 * together do not all read the same.
 */
#include <linux/hwmon.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/mutex.h>
#include <linux/platform_device.h>
#include <linux/random.h>

#define NCT1008_BASE_MIN	37000	/* lowest centre chosen at boot, millidegrees */
#define NCT1008_BASE_STEPS	5	/* two draws of 0..4: centres 37..45, peak 41 */
#define NCT1008_SPREAD		2000	/* local drift limit around the centre */
#define NCT1008_REMOTE_DELTA	7000	/* remote diode runs warmer */
#define NCT1008_PERIOD		(30 * HZ)

static DEFINE_MUTEX(nct1008_lock);
static long nct1008_base;
static long nct1008_local;
static long nct1008_remote;
static unsigned long nct1008_next;

static void nct1008_update(void)
{
	long step;
	u32 r;

	if (nct1008_next && time_before(jiffies, nct1008_next))
		return;
	nct1008_next = jiffies + NCT1008_PERIOD;

	/*
	 * A board in a steady state changes temperature over minutes: move
	 * one degree in about one period out of four (so every two minutes
	 * on average), kept within the spread around the centre.
	 */
	r = get_random_u32_below(8);
	if (r != 0 && r != 7)
		return;
	step = r ? 1 : -1;
	nct1008_local = clamp(nct1008_local + step * 1000,
			      nct1008_base - NCT1008_SPREAD,
			      nct1008_base + NCT1008_SPREAD);
	nct1008_remote = nct1008_local + NCT1008_REMOTE_DELTA - 500 +
			 (long)get_random_u32_below(5) * 250;
}

static umode_t nct1008_is_visible(const void *data,
				  enum hwmon_sensor_types type,
				  u32 attr, int channel)
{
	return (type == hwmon_temp && attr == hwmon_temp_input) ? 0444 : 0;
}

static int nct1008_read(struct device *dev, enum hwmon_sensor_types type,
			u32 attr, int channel, long *val)
{
	if (type != hwmon_temp || attr != hwmon_temp_input)
		return -EOPNOTSUPP;

	mutex_lock(&nct1008_lock);
	nct1008_update();
	*val = channel ? nct1008_remote : nct1008_local;
	mutex_unlock(&nct1008_lock);
	return 0;
}

static const struct hwmon_channel_info * const nct1008_info[] = {
	HWMON_CHANNEL_INFO(temp, HWMON_T_INPUT, HWMON_T_INPUT),
	NULL
};

static const struct hwmon_ops nct1008_ops = {
	.is_visible = nct1008_is_visible,
	.read = nct1008_read,
};

static const struct hwmon_chip_info nct1008_chip = {
	.ops = &nct1008_ops,
	.info = nct1008_info,
};

static int __init nct1008_emu_init(void)
{
	struct platform_device *pdev;
	struct device *hwmon;

	nct1008_base = NCT1008_BASE_MIN +
		       (long)(get_random_u32_below(NCT1008_BASE_STEPS) +
			      get_random_u32_below(NCT1008_BASE_STEPS)) * 1000;
	nct1008_local = nct1008_base;
	nct1008_remote = nct1008_base + NCT1008_REMOTE_DELTA;

	pdev = platform_device_register_simple("nct1008", -1, NULL, 0);
	if (IS_ERR(pdev))
		return PTR_ERR(pdev);

	hwmon = hwmon_device_register_with_info(&pdev->dev, "nct1008", NULL,
						&nct1008_chip, NULL);
	if (IS_ERR(hwmon)) {
		platform_device_unregister(pdev);
		return PTR_ERR(hwmon);
	}
	return 0;
}
device_initcall(nct1008_emu_init);
