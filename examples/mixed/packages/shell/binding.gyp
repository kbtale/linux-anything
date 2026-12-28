{
  'targets': [{
    'target_name': 'desktop',
    'sources': ['addon.cpp', '../../native/location.cpp'],
    'include_dirs': ['<!@(node -p "require(\'node-addon-api\').include")'],
    'defines': ['NAPI_DISABLE_CPP_EXCEPTIONS']
  }]
}
