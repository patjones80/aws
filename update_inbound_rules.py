'''
Update inbound rules on an AWS security group

https://docs.aws.amazon.com/boto3/latest/reference/services/ec2/securitygroup/
https://docs.aws.amazon.com/boto3/latest/reference/services/ec2/securitygroup/authorize_ingress.html

'''
import copy

import boto3
from botocore.exceptions import ClientError
import requests

class AWSRules():
    ''' Instantiate with:
            - the ID of the security group that the target rules are in
            - the description of the rules that we are targeting
    '''
    def __init__(self, group_id, target_description):
        _ec2 = boto3.resource('ec2', region_name='us-east-2')
        self.security_group = _ec2.SecurityGroup(group_id)

        self.permissions = self.security_group.ip_permissions
        self.target_description = target_description

    def get_public_ip(self):
        ''' Obtain public IP of local machine.
        '''
        try:
            _result = requests.get('https://checkip.amazonaws.com', timeout=60).text.strip()
            _result = f'{_result}/32'
        except requests.exceptions.RequestException:
            _result = ''

        return _result

    @property
    def rules(self):
        ''' Returns only a list of the rules with the target description
        '''
        _results = []

        for _rule in self.permissions:
            _attributes = {'IpProtocol': _rule['IpProtocol'], 'FromPort': _rule['FromPort'], 'ToPort': _rule['ToPort']}

            for _ips in _rule['IpRanges']:
                if _ips.get('Description', '') == self.target_description:
                    _results.append({**_attributes,
                                     **{'IpRanges': [{'Description': self.target_description, 'CidrIp': _ips['CidrIp']}]}
                                    })
        return _results

    def update_ip(self):
        ''' Update the target rules to use the new IP address (CIDR). AWS does not expose a method 
            for updating exisiting rules, we must delete and replace.
            
            TODO: check if the IP actually needs updating
        '''
        _authorize = False
        _rules = self.rules

        _new_ip = self.get_public_ip()

        if not _new_ip:
            raise Exception('Could not resolve local machine public IP address')

        _old, _new = [], []

        for _rule in _rules:
            _old.append(_rule)

            # Replace old IP with the new one in the updated rule
            _new_rule = copy.deepcopy(_rule)
            _new_rule['IpRanges'][0]['CidrIp'] = _new_ip
            _new.append(_new_rule)

        try:
            _authorize = self.security_group.authorize_ingress(IpPermissions=_new)

            if _authorize['Return']:
                _remove = self.security_group.revoke_ingress(IpPermissions=_old)

        except ClientError as e:
            error_code = e.response['Error']['Code']

            # Re-raise so that caller knows there was a problem
            raise Exception(f'AWS error {error_code}: {e.response["Error"]["Message"]}') from e

        return _authorize['Return']

rules = AWSRules(group_id='sg-00ad10b868be02b55', target_description='dell-3')

print('Replacing rules:')
print(rules.rules)

update_result = rules.update_ip()
