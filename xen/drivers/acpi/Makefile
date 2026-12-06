obj-y += tables/
obj-y += utilities/
obj-$(CONFIG_X86) += apei/

obj-bin-y += tables.init.o
obj-$(CONFIG_ACPI_NUMA) += numa.o
obj-y += osl.o
obj-$(CONFIG_PM_STATS) += pmstat.o
obj-$(CONFIG_PM_OP) += pm-op.o
obj-$(CONFIG_ACPI_CPU_TOPOLOGY) += cpu-topology.init.o

obj-$(CONFIG_X86) += hwregs.o
obj-$(CONFIG_X86) += reboot.o
