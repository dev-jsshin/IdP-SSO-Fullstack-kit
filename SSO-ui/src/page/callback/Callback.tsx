import React, { useEffect } from 'react';
import { useSearchParams, useNavigate } from 'react-router-dom';

/* 
  * CallbackPage.tsx
  * 인가 코드 수신 후 처리하는 페이지 (테스트용 페이지)
  *
*/
const CallbackPage: React.FC = () => {

  const [searchParams] = useSearchParams();
  const navigate = useNavigate();

  useEffect(() => {
    if (!searchParams.get('code')) {
      navigate('/login');
    }
  }, [searchParams, navigate]);

  return (
    <div>
      Redirect Success! 
      code : {searchParams.get('code')} 
      state : {searchParams.get('state')}
    </div>
  );
};

export default CallbackPage;