#!/usr/bin/env python
from __future__ import print_function

import argparse
import collections.abc
import datetime
import glob
import os
import sys

from cryptography import x509
from cryptography.x509.oid import NameOID
from loguru import logger

from letsencrypt import CertGenerationError, CertManagerCallable
from utils import Vhosts


class CertRenewerCallable(object):
    def __call__(self, argv=None):
        parser = self._arg_parser()
        args = parser.parse_args(argv)

        if args.log_file:
            logger.remove()  # Remove the default DEBUG level stderr sink.
            logger.add(sys.stderr, level="ERROR")  # Only ERRORs or worse go to stderr.
            logger.add(args.log_file, level="DEBUG")

        self.future = datetime.datetime.now() + datetime.timedelta(weeks=args.weeks)
        self.vhosts = Vhosts(args.vhosts_pl_path)
        self.domain_lookup = {}
        self.server_lookup = collections.defaultdict(set)

        self.fill_lookups()

        if args.list:
            self.list()
        elif args.renew:
            failed = self.renew()
            if failed:
                sys.exit(1)
        else:
            self.output()

    def step(self, s, col=4):
        print("[3%dm%d. %s[m" % (col, self.step_num, s))
        self.step_num += 1

    def fill_lookups(self):
        for vhost, data in self.vhosts.items():
            if "ssl_group" in data:
                res = "--group " + data["ssl_group"]
            else:
                res = vhost
            self.server_lookup[res] |= set(data["servers"])
            for domain in data["domains"]:
                self.domain_lookup[domain] = res

    def list(self):
        for data in sorted(self.get_cert_data(), key=lambda x: x["expiry"]):
            if data["expiry"] >= self.future:
                continue

            # Handle wildcards
            if data["filename"].startswith("wildcard"):
                print("{0}, *.{0}".format(data["filename"][9:].strip(".crt")))
                continue

            # Let's see which vhosts.pl entries the domains of the certificate map to
            vhosts_to_renew = set(
                self.domain_lookup.get(dom, dom) for dom in data["domains"]
            )
            for vhost in vhosts_to_renew.copy():
                if not vhost.startswith("--group") and vhost not in self.vhosts:
                    vhosts_to_renew.remove(vhost)
            if not vhosts_to_renew:
                print()
                continue

            for vhost in vhosts_to_renew:
                if vhost.startswith("--group"):
                    cert_filename = vhost.split(" ")[1] + ".group"
                else:
                    cert_filename = self.vhosts[vhost]["domains"][0]

            print(" ".join(vhosts_to_renew) + "," + cert_filename)

    def renew(self):
        failed = False
        for data in sorted(self.get_cert_data(), key=lambda x: x["expiry"]):
            if data["expiry"] >= self.future:
                continue

            cmc = CertManagerCallable()
            cmc_args = argparse.Namespace
            cmc_args.dry_run = False
            cmc_args.which_ca = "prod"
            cmc_args.vhosts_pl_path = "/data/vhosts.pl"
            cmc_args.all_vhosts = False
            cmc_args.force_issue = True  # Renewals are early so force.
            cmc_args.standalone_domains = []

            # Deal with wildcard certificates.
            if data["filename"].startswith("wildcard"):
                cmc_args.wildcard_cert = data["cn"]
                logger.info("Renewing wildcard %s" % data["cn"])
                try:
                    cmc(cmc_args)
                except CertGenerationError:
                    failed = True
                    logger.error("Failed to renew wildcard %s" % data["cn"])
            else:
                cmc_args.wildcard_cert = False
                vhosts_to_renew = set(
                    self.domain_lookup.get(dom, dom) for dom in data["domains"]
                )

                for vhost in vhosts_to_renew.copy():
                    if not vhost.startswith("--group") and vhost not in self.vhosts:
                        vhosts_to_renew.remove(vhost)

                if not vhosts_to_renew:
                    continue

                for vhost in vhosts_to_renew:
                    if vhost.startswith("--group"):
                        cmc_args.group = vhost.split(" ")[1]
                        logger.info("Renewing group %s" % vhost.split(" ")[1])
                        try:
                            cmc(cmc_args)
                        except CertGenerationError:
                            failed = True
                            logger.error(
                                "Failed to renew group %s" % vhost.split(" ")[1]
                            )
                    else:
                        cmc_args.group = False
                        vhost_data = self.vhosts[vhost]
                        vhost_name = vhost_data["domains"][0]

                        if (
                            "standalone_certs" in vhost_data
                            and vhost_data["standalone_certs"] == 1
                        ):
                            if len(data["domains"]) == 1:
                                domain = data["domains"][0]
                                cert_description = (
                                    f"standalone certificate for {domain} "
                                    f"under vhost {vhost_name}"
                                )
                                cmc_args.standalone_domains = [domain]
                            else:
                                logger.error(
                                    f"Cert {data['filename']} covers multiple domains "
                                    f"but associated vhost {vhost_name} is configured to "
                                    "use standalone certs, so the certificate will not be "
                                    "renewed. Please ensure standlone certs are "
                                    "covering each of the domains and then delete this cert."
                                )
                                failed = True
                                # Not worrying about a standalone domain belonging to
                                # multiple vhosts.
                                break
                        else:
                            cmc_args.vhost = [vhost]
                            cert_description = f"vhost {vhost_name}"
                        logger.info(f"Renewing {cert_description}")
                        try:
                            cmc(cmc_args)
                        except CertGenerationError:
                            failed = True
                            logger.error(f"Failed to renew {cert_description}")

        return failed

    def output(self):
        for data in sorted(self.get_cert_data(), key=lambda x: x["expiry"]):
            if data["expiry"] >= self.future:
                continue

            # We have a soon-to-be expiring certificate
            self.step_num = 1
            print("[36m%s expires at %s[m" % (data["filename"], data["expiry"]))
            if data["filename"].startswith("wildcard"):
                self.step("Dry run")
                print(
                    "sudo -u letsencrypt -i letsencrypt [33m --wildcard %s [m --dry-run --staging-ca"
                    % data["cn"]
                )
                self.step(
                    "Check the output looks sensible (e.g. contains the domains you expect)",
                    1,
                )
                self.step("Live run, Staging CA")
                print(
                    "sudo -u letsencrypt -i letsencrypt [33m --wildcard %s --force [m --live-run --staging-ca"
                    % data["cn"]
                )
                print(
                    "ls /data/letsencrypt/staging_certificates/wildcard.%s*"
                    % data["cn"]
                )
                self.step("Live run, Production CA")
                print(
                    "sudo -u letsencrypt -i letsencrypt [33m --wildcard %s --force [m --live-run --prod-ca"
                    % data["cn"]
                )
                self.step(
                    "The script will commit the certificate and key in /data/puppet and push. Puppet will deploy the new files and restart Nginx."
                )
                self.step(
                    'If you want to speed this process, either run sudo mysociety base "mysociety config" on one of the management servers'
                )
                print()
                continue

            # Let's see which vhosts.pl entries the domains of the certificate map to
            vhosts_to_renew = set(
                self.domain_lookup.get(dom, dom) for dom in data["domains"]
            )
            for vhost in vhosts_to_renew.copy():
                if not vhost.startswith("--group") and vhost not in self.vhosts:
                    print("[31mError dealing with %s[m" % vhost)
                    vhosts_to_renew.remove(vhost)
            if not vhosts_to_renew:
                print()
                continue

            # Okay, we have something we can renew
            self.step("Dry run")
            print(
                "sudo -u letsencrypt -i letsencrypt [33m"
                + " ".join(vhosts_to_renew)
                + "[m --dry-run --staging-ca"
            )
            self.step(
                "Check the output looks sensible (e.g. contains the domains you expect)",
                1,
            )
            self.step("Live run, Staging CA")
            print(
                "sudo -u letsencrypt -i letsencrypt [33m"
                + " ".join(vhosts_to_renew)
                + "[m --live-run --staging-ca"
            )
            for vhost in vhosts_to_renew:
                if vhost.startswith("--group"):
                    cert_filename = vhost.split(" ")[1] + ".group"
                else:
                    cert_filename = self.vhosts[vhost]["domains"][0]
                print("ls /data/letsencrypt/staging_certificates/%s*" % cert_filename)
            self.step("Live run, Production CA")
            print(
                "sudo -u letsencrypt -i letsencrypt [33m"
                + " ".join(vhosts_to_renew)
                + "[m --live-run --prod-ca"
            )
            for vhost in vhosts_to_renew:
                if vhost.startswith("--group"):
                    cert_filename = vhost.split(" ")[1] + ".group"
                else:
                    cert_filename = self.vhosts[vhost]["domains"][0]
                self.step(
                    "The script will commit the certificate and key in /data/puppet and push. Puppet will deploy the new files and restart Nginx."
                )
                self.step(
                    'If you want to speed this process, either run sudo mysociety base "mysociety config" on one of the management servers or to be more discriminating:'
                )
                for server in self.server_lookup.get(vhost, []):
                    server = "[32m%s[m" % server
                    print("sudo ssh %s mysociety config" % server)
                self.step("Check expiry time")
                print(
                    "openssl s_client -servername %s -connect %s:443 </dev/null 2>/dev/null | openssl x509 -noout -enddate"
                    % (vhost, vhost)
                )
                self.step(
                    "Unchanged expiry time probably means there is an old manual certificate with a different filename"
                )
            print()

    @staticmethod
    def get_cert_data():
        for crt in sorted(glob.glob("/etc/ssl/mysociety/certs/*.crt")):
            with open(crt, "rb") as f:
                cert = x509.load_pem_x509_certificate(f.read())
            # Naive UTC datetime, to match the previous behaviour.
            expiry = cert.not_valid_after_utc.replace(tzinfo=None)
            cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            cn = cns[0].value if cns else None
            try:
                ext = cert.extensions.get_extension_for_class(
                    x509.SubjectAlternativeName
                )
                san = ext.value.get_values_for_type(x509.DNSName)
                assert cn in san
            except x509.ExtensionNotFound:
                san = []
            yield {
                "filename": os.path.basename(crt),
                "domains": san,
                "cn": cn,
                "expiry": expiry,
            }

    @staticmethod
    def _arg_parser():
        parser = argparse.ArgumentParser()
        parser.add_argument(
            "--weeks", default=4, type=int, help="Number of weeks to look forward"
        )
        # Whether to just list things
        parser.add_argument(
            "--list",
            action="store_true",
            help="Just list the domains/groups for renewal with their filenames rather than full instructions for manual renewals",
        )
        # Whether to renew things
        parser.add_argument(
            "--renew",
            action="store_true",
            help="Attempt to renew certificates due to expire.",
        )
        # Misc options
        parser.add_argument(
            "--log-file",
            action="store",
            dest="log_file",
            help="When provided, all logs will be appended to the given file rather than printed to sderr except error logs, which will appear in both.",
        )
        parser.add_argument(
            "--vhosts-pl-path",
            action="store",
            dest="vhosts_pl_path",
            default="/data/vhosts.pl",
            help="Override path to vhosts.pl (FOR TESTING USE)",
        )
        return parser


def main(argv=None):
    cmc = CertRenewerCallable()
    cmc(argv)


if __name__ == "__main__":
    main()
