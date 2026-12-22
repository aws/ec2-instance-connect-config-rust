# Build ec2-instance-connect.pp.bz2 with the SELinux reference policy's
# development Makefile (package selinux-policy-devel).
all: ec2-instance-connect.pp.bz2

ec2-instance-connect.pp: ec2-instance-connect.te ec2-instance-connect.fc ec2-instance-connect.if
	$(MAKE) -f /usr/share/selinux/devel/Makefile $@

ec2-instance-connect.pp.bz2: ec2-instance-connect.pp
	bzip2 -9 -k -f $<

clean:
	rm -rf ec2-instance-connect.pp ec2-instance-connect.pp.bz2 tmp

.PHONY: all clean
