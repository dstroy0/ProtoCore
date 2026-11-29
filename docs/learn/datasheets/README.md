# Cached part datasheets

The register maps, field widths and conversion formulas that the peripheral test suite checks against.
They come from the vendor. The `.txt` file beside each `.pdf` is the form that `grep` can search, made
with `pdftotext -layout`. When the extraction mixes up the columns of a table, read that table from the
`.pdf`.

- **ad9238** (in the cache) - ADI AD9238 dual ADC: output code, data format. The register map is in
  AN-877, which is in the cache beside it as `an877.pdf`
  <https://www.analog.com/media/en/technical-documentation/data-sheets/AD9238.pdf>
- **ads1115** (in the cache) - TI ADS1115 16-bit ADC: the bits of the `config` register, PGA FSR, data
  rate <https://www.ti.com/lit/ds/symlink/ads1115.pdf>
- **fdc2214** (in the cache) - TI FDC2214, from capacitance to a digital value: register map,
  `DATA/CLOCK_DIVIDERS` <https://www.ti.com/lit/ds/symlink/fdc2214.pdf>
- **ina219** (in the cache) - TI INA219: bus and shunt voltage register layout, LSB weights, CNVR/OVF
  flags <https://www.ti.com/lit/ds/symlink/ina219.pdf>
- **ldc1614** (in the cache) - TI LDC1614, from inductance to a digital value: register map, format of
  the conversion result <https://www.ti.com/lit/ds/symlink/ldc1614.pdf>
- **mpr121** (in the cache) - NXP MPR121 touch: electrode filter, the touch and release threshold,
  register map <https://www.nxp.com/docs/en/data-sheet/MPR121.pdf>
- **pca9685** (in the cache) - NXP PCA9685 PWM: MODE1/MODE2, PRE_SCALE, LEDn ON/OFF registers
  <https://www.nxp.com/docs/en/data-sheet/PCA9685.pdf>
- **`pmbus`** (NOT IN THE CACHE) - PMBus part II: command codes, LINEAR11/LINEAR16 data formats
  <https://pmbus.org/Assets/PDFS/Public/PMBus_Specification_Part_II_Rev_1-1_20070205.pdf>
- **pn532** (in the cache) - NXP PN532 NFC: frame format, command set, checksum rules
  <https://www.nxp.com/docs/en/user-guide/141520.pdf>
- **sht3x** (in the cache) - Sensirion SHT3x: measurement commands, CRC-8 polynomial, RH/T conversion
  formulas <https://sensirion.com/media/documents/213E6A3B/63A5A569/Datasheet_SHT3x_DIS.pdf>
- **vl53l0x** (in the cache) - ST VL53L0X ToF, DS11555: I2C device address 0x52. That is the 8-bit
  form, and thus 0x29 on a 7-bit API. It also has the reference registers of Table 5,
  and the byte order <https://www.st.com/resource/en/datasheet/vl53l0x.pdf>.
  The range registers are NOT in the data sheet. Two more sources have them:
    - `vl53l0x_um2039.pdf` (in the cache) - the API user manual. Table 1 is the RangeStatus at the API
      level, where 0 is Range Valid. This is a different scale from the raw DeviceRangeStatus in the
      register. If you mix up the two, the validity test gives the opposite result
      <https://www.st.com/resource/en/user_manual/um2039-...-stmicroelectronics.pdf>
    - The API header of ST, `vl53l0x_device.h` (not in the cache, because it is source and not a
      document) - the register addresses, and `VL53L0X_DEVICEERROR_RANGECOMPLETE = 11`. That is the raw
      DeviceRangeStatus value that means a completed measurement
      <https://github.com/stm32duino/VL53L0X/blob/main/src/vl53l0x_device.h>
