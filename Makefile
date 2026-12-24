TARGET := iphone:clang:latest:15.0
INSTALL_TARGET_PROCESSES = Walmart
ARCHS = arm64 arm64e
THEOS_PACKAGE_SCHEME ?= roothide

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = wmprobe

wmprobe_FILES = wmprobe.m
wmprobe_CFLAGS = -fobjc-arc -Wno-deprecated-declarations -Wno-unused-function -O2
wmprobe_FRAMEWORKS = Foundation UIKit CoreGraphics CoreMotion CoreLocation Security CFNetwork SystemConfiguration CoreTelephony
wmprobe_LIBRARIES = substrate

include $(THEOS_MAKE_PATH)/tweak.mk
